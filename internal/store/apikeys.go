package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// apiKeysChannel is notified, in the transaction that changes them, whenever
// API keys or revocations change. PostgreSQL delivers it at commit. The
// notification carries nothing: a listener reads the keys again.
const apiKeysChannel = "tavian_api_keys" //nolint:gosec // the name of a notification channel, not a credential

// listenCheck is how long a listener waits without a notification before it
// checks that its connection still answers.
const listenCheck = time.Minute

// APIKey is a key kept in the database.
type APIKey struct {
	ID                string
	Team              string
	Application       string
	AllowedModels     []string
	MaxClassification string
	CreatedAt         time.Time
	CreatedBy         string
}

// APIKeySecret is one secret of a key: the SHA-256 of it, in hex.
type APIKeySecret struct {
	Hash  string
	KeyID string
	// ExpiresAt is the instant from which the secret is refused; zero: never.
	ExpiresAt time.Time
}

// KeySet is everything the database knows about API keys, read at one instant.
type KeySet struct {
	Keys map[string]APIKey // by id
	// Secrets includes the expired ones: a secret that the database knows is
	// governed by the database, expired or not.
	Secrets []APIKeySecret
	Revoked map[string]time.Time // key id -> when
}

// LoadAPIKeys reads the keys, their secrets and the revocations as they were at
// one instant.
func (s *Store) LoadAPIKeys(ctx context.Context) (KeySet, error) {
	set := KeySet{Keys: map[string]APIKey{}, Revoked: map[string]time.Time{}}
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		rs, err := tx.Query(ctx, `SELECT id, team, application, allowed_models, max_classification, created_at, created_by FROM api_keys`)
		if err != nil {
			return err
		}
		var k APIKey
		if _, err := pgx.ForEachRow(rs, []any{&k.ID, &k.Team, &k.Application, &k.AllowedModels, &k.MaxClassification, &k.CreatedAt, &k.CreatedBy}, func() error {
			c := k
			c.CreatedAt = c.CreatedAt.UTC()
			set.Keys[c.ID] = c
			return nil
		}); err != nil {
			return err
		}
		rs, err = tx.Query(ctx, `SELECT hash, key_id, expires_at FROM api_key_secrets`)
		if err != nil {
			return err
		}
		var (
			sec     APIKeySecret
			expires *time.Time
		)
		if _, err := pgx.ForEachRow(rs, []any{&sec.Hash, &sec.KeyID, &expires}, func() error {
			c := sec
			if expires != nil {
				c.ExpiresAt = expires.UTC()
			}
			set.Secrets = append(set.Secrets, c)
			return nil
		}); err != nil {
			return err
		}
		rs, err = tx.Query(ctx, `SELECT key_id, revoked_at FROM api_key_revocations`)
		if err != nil {
			return err
		}
		var (
			id string
			at time.Time
		)
		_, err = pgx.ForEachRow(rs, []any{&id, &at}, func() error {
			set.Revoked[id] = at.UTC()
			return nil
		})
		return err
	})
	if err != nil {
		return KeySet{}, fmt.Errorf("read API keys: %w", err)
	}
	return set, nil
}

// CreateAPIKey stores a key with its first secret and the record of who
// created it, in one transaction.
func (s *Store) CreateAPIKey(ctx context.Context, k APIKey, secret APIKeySecret, c AdminChange) error {
	return s.changeAPIKeys(ctx, "create API key", func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
INSERT INTO api_keys (id, team, application, allowed_models, max_classification, created_at, created_by)
VALUES ($1, $2, $3, $4, $5, $6, $7)`,
			k.ID, k.Team, k.Application, k.AllowedModels, k.MaxClassification, k.CreatedAt, k.CreatedBy); err != nil {
			return err
		}
		var expires *time.Time
		if !secret.ExpiresAt.IsZero() {
			expires = &secret.ExpiresAt
		}
		if _, err := tx.Exec(ctx, `INSERT INTO api_key_secrets (hash, key_id, created_at, expires_at) VALUES ($1, $2, $3, $4)`,
			secret.Hash, k.ID, k.CreatedAt, expires); err != nil {
			return err
		}
		return recordAdminChange(ctx, tx, c)
	})
}

// Revocation is what revoking a key did.
type Revocation struct {
	// RevokedAt is when the key was revoked, the first time.
	RevokedAt time.Time
	// Already says that it was revoked before this call.
	Already bool
	// InDatabase says that the database holds a key with this id.
	InDatabase bool
}

// RevokeAPIKey puts the key id on the revocation list and records it in c, in
// one transaction. inFile says that the running configuration has a key with
// this id. An id that is neither there nor in the database is ErrNotFound, and
// nothing is written. Revoking again changes nothing and is recorded too.
func (s *Store) RevokeAPIKey(ctx context.Context, id string, inFile bool, c AdminChange) (Revocation, error) {
	var out Revocation
	err := s.changeAPIKeys(ctx, "revoke API key", func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM api_keys WHERE id = $1)`, id).Scan(&out.InDatabase); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `SELECT revoked_at FROM api_key_revocations WHERE key_id = $1`, id).Scan(&out.RevokedAt)
		switch {
		case err == nil:
			out.Already = true
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		case !inFile && !out.InDatabase:
			return ErrNotFound
		default:
			// two calls at once: the first one's row and time stand
			if err := tx.QueryRow(ctx, `
INSERT INTO api_key_revocations (key_id, revoked_at, revoked_by) VALUES ($1, $2, $3)
ON CONFLICT (key_id) DO UPDATE SET key_id = EXCLUDED.key_id
RETURNING revoked_at`, id, c.OccurredAt, c.Actor).Scan(&out.RevokedAt); err != nil {
				return err
			}
		}
		out.RevokedAt = out.RevokedAt.UTC()
		detail, err := json.Marshal(map[string]any{"in_file": inFile, "in_database": out.InDatabase, "already_revoked": out.Already})
		if err != nil {
			return err
		}
		c.Detail = detail
		return recordAdminChange(ctx, tx, c)
	})
	if err != nil {
		return Revocation{}, err
	}
	return out, nil
}

// changeAPIKeys runs a change of the keys in a transaction and tells the
// listeners about it.
func (s *Store) changeAPIKeys(ctx context.Context, what string, change func(pgx.Tx) error) error {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := change(tx); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `SELECT pg_notify($1, '')`, apiKeysChannel)
		return err
	})
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	return nil
}

// ListenAPIKeys calls changed each time API keys or revocations change, until
// ctx is done or the connection fails. listening is called once the connection
// receives notifications, with its server process id: what changed before
// then was not heard. The connection is taken out of the pool and closed on
// return.
func (s *Store) ListenAPIKeys(ctx context.Context, listening func(pid uint32), changed func()) error {
	pooled, err := s.pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("listen for API key changes: %w", err)
	}
	conn := pooled.Hijack()
	defer func() {
		cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = conn.Close(cctx)
	}()
	if _, err := conn.Exec(ctx, `LISTEN `+apiKeysChannel); err != nil {
		return fmt.Errorf("listen for API key changes: %w", err)
	}
	listening(conn.PgConn().PID())
	for {
		wctx, cancel := context.WithTimeout(ctx, listenCheck)
		_, err := conn.WaitForNotification(wctx)
		quiet := errors.Is(wctx.Err(), context.DeadlineExceeded)
		cancel()
		switch {
		case err == nil:
			changed()
			continue
		case ctx.Err() != nil:
			return ctx.Err()
		case quiet && !conn.IsClosed():
			pctx, pcancel := context.WithTimeout(ctx, 10*time.Second)
			err = conn.Ping(pctx)
			pcancel()
			if err == nil {
				continue
			}
		}
		return fmt.Errorf("listen for API key changes: %w", err)
	}
}
