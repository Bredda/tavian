// Package keys holds in memory what the database says about API keys (their
// secrets and the revocation list, ADR-0018) and keeps it up to date: at each
// change PostgreSQL notifies, and by reading it again every few seconds in
// case a notification was missed. Requests are authenticated from memory.
package keys

import (
	"context"
	"log/slog"
	"maps"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bredda/tavian/internal/config"
	"github.com/bredda/tavian/internal/store"
)

// loadTimeout bounds one read of the keys.
const loadTimeout = 10 * time.Second

// Source is what the table needs from the database (store.Store).
type Source interface {
	LoadAPIKeys(ctx context.Context) (store.KeySet, error)
	ListenAPIKeys(ctx context.Context, listening func(pid uint32), changed func()) error
}

// Options set how a Table follows the database.
type Options struct {
	PollEvery    time.Duration
	MaxStaleness time.Duration
	Log          *slog.Logger
	Now          func() time.Time // for tests; defaults to time.Now
}

// state is one reading of the database. It is never modified once published.
type state struct {
	byHash  map[string]*config.APIKey
	revoked map[string]bool
	keys    int
	readAt  time.Time
}

// Table is the in-memory view of the database keys. The zero value is not
// usable: see New. Lookup, Revoked and Fresh do no I/O and take no lock.
type Table struct {
	src  Source
	opts Options
	cur  atomic.Pointer[state]
	// mu serialises what changes cur, so that an older reading can never
	// replace a newer one, or undo a revocation applied by Revoke.
	mu sync.Mutex
}

// New returns an empty table. Call Load before serving, then Run.
func New(src Source, o Options) *Table {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	t := &Table{src: src, opts: o}
	t.cur.Store(&state{byHash: map[string]*config.APIKey{}, revoked: map[string]bool{}})
	return t
}

// Load reads the database and replaces what is in memory. On error what is in
// memory stays.
func (t *Table) Load(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	// taken before reading: what is read is at least as recent as that
	at := t.opts.Now()
	lctx, cancel := context.WithTimeout(ctx, loadTimeout)
	defer cancel()
	set, err := t.src.LoadAPIKeys(lctx)
	if err != nil {
		return err
	}
	next := &state{byHash: make(map[string]*config.APIKey, len(set.Secrets)), revoked: make(map[string]bool, len(set.Revoked)), keys: len(set.Keys), readAt: at}
	for _, s := range set.Secrets {
		k, ok := set.Keys[s.KeyID]
		if !ok {
			continue
		}
		next.byHash[s.Hash] = &config.APIKey{
			ID: k.ID, Team: k.Team, Application: k.Application, AllowedModels: k.AllowedModels,
			MaxClassification: config.Classification(k.MaxClassification), ExpiresAt: s.ExpiresAt,
		}
	}
	for id := range set.Revoked {
		next.revoked[id] = true
	}
	t.cur.Store(next)
	return nil
}

// Revoke applies a revocation that is already committed to the database,
// without waiting for the next reading of it.
func (t *Table) Revoke(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	next := *t.cur.Load()
	next.revoked = maps.Clone(next.revoked)
	next.revoked[id] = true
	t.cur.Store(&next)
}

// Lookup returns the database key holding the secret with this hash.
func (t *Table) Lookup(hash string) (*config.APIKey, bool) {
	k, ok := t.cur.Load().byHash[hash]
	return k, ok
}

// Revoked says whether the key id is on the revocation list.
func (t *Table) Revoked(id string) bool { return t.cur.Load().revoked[id] }

// Fresh says whether the last successful reading is recent enough for the
// database keys to be served.
func (t *Table) Fresh() bool { return t.Age() <= t.opts.MaxStaleness }

// Age is how long ago the database was last read successfully.
func (t *Table) Age() time.Duration { return t.opts.Now().Sub(t.cur.Load().readAt) }

// Counts returns how many keys the database holds and how many ids are
// revoked, as of the last reading.
func (t *Table) Counts() (keys, revoked int) {
	s := t.cur.Load()
	return s.keys, len(s.revoked)
}

// Run keeps the table up to date until ctx is done.
func (t *Table) Run(ctx context.Context) {
	wake := make(chan struct{}, 1)
	signal := func() {
		select {
		case wake <- struct{}{}:
		default: // a reading is already due
		}
	}
	listening := make(chan struct{})
	go func() {
		defer close(listening)
		t.listen(ctx, signal)
	}()
	tick := time.NewTicker(t.opts.PollEvery)
	defer tick.Stop()
	var failing, stale bool
	for {
		select {
		case <-ctx.Done():
			<-listening
			return
		case <-tick.C:
		case <-wake:
		}
		err := t.Load(ctx)
		switch {
		case err != nil && ctx.Err() != nil:
			continue
		case err != nil && !failing:
			failing = true
			t.opts.Log.Error("reading the API keys failed: keeping what was read before", "error", err)
		case err == nil && failing:
			failing = false
			t.opts.Log.Info("the API keys are read again")
		}
		if now := !t.Fresh(); now != stale {
			stale = now
			if stale {
				t.opts.Log.Error("the API keys are too old: database keys are refused until they are read again",
					"age", t.Age().Round(time.Second), "max", t.opts.MaxStaleness)
			}
		}
	}
}

// listen waits for the notifications of changes, connecting again when the
// connection fails. Polling goes on meanwhile.
func (t *Table) listen(ctx context.Context, changed func()) {
	const first, longest = time.Second, 30 * time.Second
	wait, down := first, false
	for ctx.Err() == nil {
		err := t.src.ListenAPIKeys(ctx, func(uint32) {
			if down {
				t.opts.Log.Info("changes of the API keys are notified again")
			}
			wait, down = first, false
			changed() // what changed while nobody listened
		}, changed)
		if ctx.Err() != nil {
			return
		}
		if !down {
			down = true
			t.opts.Log.Warn("changes of the API keys are no longer notified, polling only until reconnected",
				"error", err, "poll_every", t.opts.PollEvery)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = min(2*wait, longest)
	}
}
