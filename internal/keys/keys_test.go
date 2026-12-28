package keys

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/bredda/tavian/internal/config"
	"github.com/bredda/tavian/internal/store"
)

// fakeSource is a database whose content, failures and notifications a test
// decides.
type fakeSource struct {
	mu     sync.Mutex
	set    store.KeySet
	err    error
	loads  int
	during func() // runs inside a load, after the content was taken

	listens int
	refuse  int // how many connection attempts fail before one listens
	changed func()
	drop    chan error // ends the current listener
}

func newFake() *fakeSource { return &fakeSource{drop: make(chan error)} }

func (f *fakeSource) put(set store.KeySet, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.set, f.err = set, err
}

func (f *fakeSource) LoadAPIKeys(context.Context) (store.KeySet, error) {
	f.mu.Lock()
	set, err, during := f.set, f.err, f.during
	f.loads++
	f.mu.Unlock()
	if during != nil {
		during()
	}
	return set, err
}

func (f *fakeSource) ListenAPIKeys(ctx context.Context, listening func(uint32), changed func()) error {
	f.mu.Lock()
	f.listens++
	f.changed = changed
	refused := f.listens <= f.refuse
	f.mu.Unlock()
	if refused {
		return errors.New("connection refused")
	}
	listening(1)
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-f.drop:
		return err
	}
}

func (f *fakeSource) notify() {
	f.mu.Lock()
	changed := f.changed
	f.mu.Unlock()
	changed()
}

func (f *fakeSource) count() (loads, listens int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.loads, f.listens
}

func oneKey(revoked ...string) store.KeySet {
	set := store.KeySet{
		Keys: map[string]store.APIKey{"app": {ID: "app", Team: "t", Application: "a", AllowedModels: []string{"m-*"}, MaxClassification: "confidential"}},
		Secrets: []store.APIKeySecret{
			{Hash: "h1", KeyID: "app"},
			{Hash: "h2", KeyID: "app", ExpiresAt: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)},
			{Hash: "orphan", KeyID: "gone"},
		},
		Revoked: map[string]time.Time{},
	}
	for _, id := range revoked {
		set.Revoked[id] = time.Now()
	}
	return set
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal("never happened: " + what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func run(t *testing.T, table *Table) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); table.Run(ctx) }()
	stop = func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("Run did not return")
		}
	}
	t.Cleanup(cancel)
	return stop
}

func TestLoadGivesEachSecretItsKeyAndExpiry(t *testing.T) {
	f := newFake()
	f.put(oneKey("other"), nil)
	table := New(f, Options{MaxStaleness: time.Minute})
	if _, ok := table.Lookup("h1"); ok || table.Fresh() {
		t.Fatal("an unread table holds nothing and is not fresh")
	}
	if err := table.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	k, ok := table.Lookup("h1")
	if !ok || k.ID != "app" || k.Team != "t" || k.Application != "a" || k.MaxClassification != config.Classification("confidential") ||
		len(k.AllowedModels) != 1 || !k.ExpiresAt.IsZero() {
		t.Fatalf("h1 = %+v %v", k, ok)
	}
	if k2, ok := table.Lookup("h2"); !ok || k2.ExpiresAt.Year() != 2027 || k2.ID != "app" {
		t.Errorf("h2 = %+v %v", k2, ok)
	}
	if _, ok := table.Lookup("orphan"); ok {
		t.Error("a secret without a key must not authenticate")
	}
	if !table.Revoked("other") || table.Revoked("app") {
		t.Error("revocation list")
	}
	if keys, revoked := table.Counts(); keys != 1 || revoked != 1 {
		t.Errorf("counts = %d %d", keys, revoked)
	}
}

func TestAFailedReadingKeepsWhatWasReadAndAges(t *testing.T) {
	f := newFake()
	f.put(oneKey("other"), nil)
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	table := New(f, Options{MaxStaleness: 15 * time.Minute, Now: func() time.Time { return now }})
	if err := table.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.put(store.KeySet{}, errors.New("down"))
	for _, c := range []struct {
		after time.Duration
		fresh bool
	}{{14 * time.Minute, true}, {time.Minute, true}, {time.Second, false}} {
		now = now.Add(c.after)
		if err := table.Load(context.Background()); err == nil {
			t.Fatal("the reading should have failed")
		}
		if table.Fresh() != c.fresh {
			t.Errorf("after %s: fresh = %v, want %v", table.Age(), table.Fresh(), c.fresh)
		}
	}
	// stale or not, what was read stays: the revocations above all
	if _, ok := table.Lookup("h1"); !ok || !table.Revoked("other") {
		t.Error("a failed reading dropped what was known")
	}
	f.put(oneKey(), nil)
	if err := table.Load(context.Background()); err != nil || !table.Fresh() || table.Age() != 0 {
		t.Errorf("read again: %v, age %s", err, table.Age())
	}
}

func TestARevocationIsNotUndoneByAReadingAlreadyUnderWay(t *testing.T) {
	f := newFake()
	f.put(oneKey(), nil)
	table := New(f, Options{MaxStaleness: time.Minute})
	if err := table.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	// a reading takes the content from before the revocation, and is slow
	reading, release := make(chan struct{}), make(chan struct{})
	f.during = func() { close(reading); <-release }
	loaded := make(chan error)
	go func() { loaded <- table.Load(context.Background()) }()
	<-reading
	revoked := make(chan struct{})
	go func() { table.Revoke("app"); close(revoked) }()
	select {
	case <-revoked: // applied early: the reading must not undo it
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	if err := <-loaded; err != nil {
		t.Fatal(err)
	}
	<-revoked
	if !table.Revoked("app") {
		t.Fatal("an older reading brought a revoked key back")
	}
	if _, ok := table.Lookup("h1"); !ok {
		t.Error("revoking lost the keys")
	}
}

func TestRevokeDoesNotChangeWhatRequestsAreReading(t *testing.T) {
	f := newFake()
	f.put(oneKey("other"), nil)
	table := New(f, Options{MaxStaleness: time.Minute})
	if err := table.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	before := table.cur.Load()
	table.Revoke("app")
	if before.revoked["app"] || !table.Revoked("app") || !table.Revoked("other") {
		t.Errorf("before = %v, now app %v", before.revoked, table.Revoked("app"))
	}
}

func TestRunReadsAtEachNotificationAndEachPoll(t *testing.T) {
	t.Run("notification", func(t *testing.T) {
		f := newFake()
		table := New(f, Options{PollEvery: time.Hour, MaxStaleness: time.Hour})
		stop := run(t, table)
		defer stop()
		eventually(t, "a first reading once listening", func() bool { loads, _ := f.count(); return loads >= 1 })
		f.put(oneKey("app"), nil)
		f.notify()
		eventually(t, "the revocation", func() bool { return table.Revoked("app") })
	})
	t.Run("poll", func(t *testing.T) {
		f := newFake()
		table := New(f, Options{PollEvery: 10 * time.Millisecond, MaxStaleness: time.Hour})
		stop := run(t, table)
		defer stop()
		eventually(t, "a first reading", func() bool { loads, _ := f.count(); return loads >= 1 })
		f.put(oneKey("app"), nil)
		eventually(t, "the revocation, without a notification", func() bool { return table.Revoked("app") })
	})
}

func TestALostListenerIsReplacedAndWhatWasMissedIsRead(t *testing.T) {
	f := newFake()
	table := New(f, Options{PollEvery: time.Hour, MaxStaleness: time.Hour})
	stop := run(t, table)
	defer stop()
	eventually(t, "listening", func() bool { _, listens := f.count(); return listens == 1 })
	f.put(oneKey("app"), nil) // changed, and the notification is lost with the connection
	f.drop <- errors.New("connection reset")
	eventually(t, "listening again", func() bool { _, listens := f.count(); return listens == 2 })
	eventually(t, "what changed meanwhile", func() bool { return table.Revoked("app") })
}

func TestAListenerThatCannotConnectIsTriedAgainSoon(t *testing.T) {
	f := newFake()
	f.refuse = 1
	table := New(f, Options{PollEvery: time.Hour, MaxStaleness: time.Hour})
	stop := run(t, table)
	defer stop()
	eventually(t, "a second attempt", func() bool { _, listens := f.count(); return listens == 2 })
	eventually(t, "a reading once it listens", func() bool { loads, _ := f.count(); return loads >= 1 })
}
