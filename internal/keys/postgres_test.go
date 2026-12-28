package keys

import (
	"context"
	"testing"
	"time"

	"github.com/bredda/tavian/internal/store"
	"github.com/bredda/tavian/internal/store/storetest"
)

// Two gateways on one database: what is revoked through one is refused by the
// other. These tests need a PostgreSQL: see internal/store/storetest.
func TestARevocationReachesAnotherInstance(t *testing.T) {
	for _, c := range []struct {
		name string
		poll time.Duration
		src  func(*store.Store) Source
	}{
		// an hour between polls: only the notification can bring it
		{"by notification", time.Hour, func(s *store.Store) Source { return s }},
		{"by polling when notifications do not arrive", 100 * time.Millisecond, func(s *store.Store) Source { return deaf{s} }},
	} {
		t.Run(c.name, func(t *testing.T) {
			st, _ := storetest.New(t)
			other := New(c.src(st), Options{PollEvery: c.poll, MaxStaleness: time.Hour})
			if err := other.Load(context.Background()); err != nil {
				t.Fatal(err)
			}
			stop := run(t, other)
			defer stop()
			at := time.Now().UTC()
			change := func(id, action string) store.AdminChange {
				return store.AdminChange{EventID: id, OccurredAt: at, Actor: "alice", Action: action, Outcome: store.OutcomeApplied}
			}
			err := st.CreateAPIKey(context.Background(),
				store.APIKey{ID: "app", AllowedModels: []string{"m"}, MaxClassification: "internal", CreatedAt: at, CreatedBy: "alice"},
				store.APIKeySecret{Hash: "h"}, change("c", "apikey.create"))
			if err != nil {
				t.Fatal(err)
			}
			eventually(t, "the new key", func() bool { _, ok := other.Lookup("h"); return ok })
			if _, err := st.RevokeAPIKey(context.Background(), "app", false, change("r", "apikey.revoke")); err != nil {
				t.Fatal(err)
			}
			eventually(t, "the revocation", func() bool { return other.Revoked("app") })
		})
	}
}

// deaf is a database whose notifications never arrive.
type deaf struct{ *store.Store }

func (deaf) ListenAPIKeys(ctx context.Context, _ func(uint32), _ func()) error {
	<-ctx.Done()
	return ctx.Err()
}
