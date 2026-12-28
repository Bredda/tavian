package store_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bredda/tavian/internal/store"
	"github.com/bredda/tavian/internal/store/storetest"
)

var keyTime = time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

func keyChange(event, action, target string) store.AdminChange {
	return store.AdminChange{EventID: event, OccurredAt: keyTime, Actor: "alice", Action: action, Target: target, Outcome: store.OutcomeApplied}
}

func createKey(t *testing.T, st *store.Store, id, hash string, expires time.Time) {
	t.Helper()
	err := st.CreateAPIKey(context.Background(),
		store.APIKey{ID: id, Team: "t", Application: "a", AllowedModels: []string{"m-*", "n"}, MaxClassification: "internal", CreatedAt: keyTime, CreatedBy: "alice"},
		store.APIKeySecret{Hash: hash, KeyID: id, ExpiresAt: expires}, keyChange("create-"+id, "apikey.create", id))
	if err != nil {
		t.Fatal(err)
	}
}

func rows(t *testing.T, st *store.Store, sql string) int {
	t.Helper()
	var n int
	if err := st.Pool().QueryRow(context.Background(), sql).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestAPIKeysAreReadAsTheyWereStored(t *testing.T) {
	st, _ := storetest.New(t)
	ctx := context.Background()
	set, err := st.LoadAPIKeys(ctx)
	if err != nil || len(set.Keys)+len(set.Secrets)+len(set.Revoked) != 0 {
		t.Fatalf("empty: %+v %v", set, err)
	}
	expires := keyTime.Add(time.Hour)
	createKey(t, st, "one", "hash-one", time.Time{})
	createKey(t, st, "two", "hash-two", expires)
	set, err = st.LoadAPIKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	k := set.Keys["one"]
	if len(set.Keys) != 2 || k.Team != "t" || k.Application != "a" || !slices.Equal(k.AllowedModels, []string{"m-*", "n"}) ||
		k.MaxClassification != "internal" || !k.CreatedAt.Equal(keyTime) || k.CreatedBy != "alice" {
		t.Errorf("keys = %+v", set.Keys)
	}
	got := map[string]store.APIKeySecret{}
	for _, s := range set.Secrets {
		got[s.Hash] = s
	}
	if len(got) != 2 || got["hash-one"].KeyID != "one" || !got["hash-one"].ExpiresAt.IsZero() || !got["hash-two"].ExpiresAt.Equal(expires) {
		t.Errorf("secrets = %+v", got)
	}
	// a secret hash belongs to one key, and a refused creation leaves nothing
	err = st.CreateAPIKey(ctx, store.APIKey{ID: "three", AllowedModels: []string{"m"}, MaxClassification: "internal", CreatedAt: keyTime, CreatedBy: "alice"},
		store.APIKeySecret{Hash: "hash-one"}, keyChange("create-three", "apikey.create", "three"))
	if err == nil {
		t.Fatal("two keys with the same secret")
	}
	if n := rows(t, st, `SELECT count(*) FROM api_keys`); n != 2 {
		t.Errorf("keys = %d", n)
	}
	if n := rows(t, st, `SELECT count(*) FROM admin_changes`); n != 2 {
		t.Errorf("records = %d", n)
	}
}

func TestRevokingIsRecordedInTheSameTransaction(t *testing.T) {
	st, _ := storetest.New(t)
	ctx := context.Background()
	createKey(t, st, "db-key", "hash-db", time.Time{})

	for _, c := range []struct {
		id     string
		inFile bool
		inDB   bool
	}{{"db-key", false, true}, {"file-key", true, false}} {
		res, err := st.RevokeAPIKey(ctx, c.id, c.inFile, keyChange("revoke-"+c.id, "apikey.revoke", c.id))
		if err != nil || res.Already || res.InDatabase != c.inDB || !res.RevokedAt.Equal(keyTime) {
			t.Fatalf("%s: %+v %v", c.id, res, err)
		}
	}
	// again, later, by someone else: the first time stands, and the call is recorded
	later := keyChange("revoke-again", "apikey.revoke", "db-key")
	later.OccurredAt, later.Actor = keyTime.Add(time.Hour), "bob"
	res, err := st.RevokeAPIKey(ctx, "db-key", false, later)
	if err != nil || !res.Already || !res.RevokedAt.Equal(keyTime) {
		t.Fatalf("again: %+v %v", res, err)
	}
	// a key that was revoked stays known once it has left the file
	if res, err = st.RevokeAPIKey(ctx, "file-key", false, keyChange("revoke-gone", "apikey.revoke", "file-key")); err != nil || !res.Already {
		t.Errorf("gone from the file: %+v %v", res, err)
	}

	set, err := st.LoadAPIKeys(ctx)
	if err != nil || len(set.Revoked) != 2 || !set.Revoked["db-key"].Equal(keyTime) || !set.Revoked["file-key"].Equal(keyTime) {
		t.Errorf("revoked = %v %v", set.Revoked, err)
	}
	for event, wants := range map[string][]string{
		"revoke-db-key":   {`"in_file": false`, `"in_database": true`, `"already_revoked": false`},
		"revoke-file-key": {`"in_file": true`, `"in_database": false`, `"already_revoked": false`},
		"revoke-again":    {`"already_revoked": true`},
	} {
		var detail string
		if err := st.Pool().QueryRow(ctx, `SELECT detail::text FROM admin_changes WHERE event_id = $1`, event).Scan(&detail); err != nil {
			t.Fatal(err)
		}
		for _, want := range wants {
			if !strings.Contains(detail, want) {
				t.Errorf("%s: detail %s lacks %s", event, detail, want)
			}
		}
	}
	if n := rows(t, st, `SELECT count(*) FROM outbox WHERE kind = 'admin_change' AND event_id LIKE 'revoke-%'`); n != 4 {
		t.Errorf("chained events = %d", n)
	}

	// an unknown id writes nothing
	if _, err := st.RevokeAPIKey(ctx, "nobody", false, keyChange("revoke-nobody", "apikey.revoke", "nobody")); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("unknown: %v", err)
	}
	if n := rows(t, st, `SELECT count(*) FROM admin_changes WHERE event_id = 'revoke-nobody'`); n != 0 {
		t.Errorf("records of an unknown key = %d", n)
	}
}

func TestARevocationThatCannotBeRecordedIsNotMade(t *testing.T) {
	st, _ := storetest.New(t)
	ctx := context.Background()
	if _, err := st.Pool().Exec(ctx, `ALTER TABLE outbox ADD CONSTRAINT refuse CHECK (kind <> 'admin_change')`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.RevokeAPIKey(ctx, "file-key", true, keyChange("r", "apikey.revoke", "file-key")); err == nil {
		t.Fatal("revoked without a record")
	}
	if n := rows(t, st, `SELECT count(*) FROM api_key_revocations`); n != 0 {
		t.Errorf("revocations = %d", n)
	}
}

func TestListenHearsTheChangesOfTheKeys(t *testing.T) {
	st, _ := storetest.New(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	listening, changed, done := make(chan uint32, 1), make(chan struct{}, 8), make(chan error, 1)
	go func() {
		done <- st.ListenAPIKeys(ctx, func(pid uint32) { listening <- pid }, func() { changed <- struct{}{} })
	}()
	wait := func(what string, c <-chan struct{}) {
		t.Helper()
		select {
		case <-c:
		case <-time.After(10 * time.Second):
			t.Fatal("never heard: " + what)
		}
	}
	var pid uint32
	select {
	case pid = <-listening:
	case err := <-done:
		t.Fatal(err)
	case <-time.After(10 * time.Second):
		t.Fatal("never listened")
	}
	createKey(t, st, "one", "hash-one", time.Time{})
	wait("a creation", changed)
	if _, err := st.RevokeAPIKey(ctx, "one", false, keyChange("r", "apikey.revoke", "one")); err != nil {
		t.Fatal(err)
	}
	wait("a revocation", changed)

	// a lost connection is an error, for the caller to listen again
	if _, err := st.Pool().Exec(ctx, `SELECT pg_terminate_backend($1)`, int(pid)); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Error("no error")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the lost connection went unnoticed")
	}
}
