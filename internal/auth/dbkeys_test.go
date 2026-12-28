package auth

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bredda/tavian/internal/config"
)

type table struct {
	keys    map[string]*config.APIKey // by secret
	revoked map[string]bool
	stale   bool
}

func (t table) Revoked(id string) bool { return t.revoked[id] }
func (t table) Fresh() bool            { return !t.stale }

func (t table) Lookup(hash string) (*config.APIKey, bool) {
	for secret, k := range t.keys {
		if HashKey(secret) == hash {
			return k, true
		}
	}
	return nil, false
}

func TestKeysOfTheDatabase(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	// the file holds "tav_file" and "tav_both"; the database "tav_db",
	// "tav_old" (expired) and "tav_both" too, with other attributes
	holder := &config.Holder{}
	holder.Store(&config.Snapshot{Keys: map[string]*config.APIKey{
		HashKey("tav_file"): {ID: "file-app", Team: "from-file"},
		HashKey("tav_both"): {ID: "moved", Team: "from-file"},
		HashKey("tav_old"):  {ID: "moved", Team: "from-file"},
	}})
	db := func() table {
		return table{
			keys: map[string]*config.APIKey{
				"tav_db":   {ID: "db-app", Team: "from-db", AllowedModels: []string{"m"}, MaxClassification: config.Classification("restricted")},
				"tav_both": {ID: "moved", Team: "from-db"},
				"tav_old":  {ID: "moved", Team: "from-db", ExpiresAt: now.Add(-time.Second)},
			},
			revoked: map[string]bool{},
		}
	}
	authenticate := func(tb table, secret string) (*Identity, error) {
		a := APIKeyAuthenticator{Snap: holder, Keys: tb, Now: func() time.Time { return now }}
		return a.Authenticate(req("Bearer " + secret))
	}
	accepted := func(t *testing.T, tb table, secret, team string) {
		t.Helper()
		id, err := authenticate(tb, secret)
		if err != nil || id.Team != team {
			t.Errorf("%s: %+v %v, want team %s", secret, id, err, team)
		}
	}
	refused := func(t *testing.T, tb table, secret string, want error, reason string) {
		t.Helper()
		id, err := authenticate(tb, secret)
		if id != nil || !errors.Is(err, want) || !strings.Contains(err.Error(), reason) {
			t.Errorf("%s: %+v %v, want %v with %q", secret, id, err, want, reason)
		}
	}

	t.Run("fresh", func(t *testing.T) {
		tb := db()
		accepted(t, tb, "tav_file", "from-file")
		accepted(t, tb, "tav_db", "from-db")
		accepted(t, tb, "tav_both", "from-db") // the database governs what it knows
		refused(t, tb, "tav_old", ErrUnauthenticated, "expired")
		refused(t, tb, "tav_nobody", ErrUnauthenticated, "unknown")
		if id, _ := authenticate(tb, "tav_db"); id.KeyID != "db-app" || id.Method != "api_key" || !id.CanUseModel("m") ||
			id.MaxClassification != config.Classification("restricted") {
			t.Errorf("identity = %+v", id)
		}
	})
	t.Run("revoked", func(t *testing.T) {
		tb := db()
		tb.revoked = map[string]bool{"file-app": true, "db-app": true, "moved": true}
		for _, s := range []string{"tav_file", "tav_db", "tav_both"} {
			refused(t, tb, s, ErrUnauthenticated, "revoked")
		}
	})
	t.Run("stale", func(t *testing.T) {
		tb := db()
		tb.stale = true
		accepted(t, tb, "tav_file", "from-file")
		// not served, and not from the file either: the database governs them
		refused(t, tb, "tav_db", ErrUnavailable, "keys_max_staleness")
		refused(t, tb, "tav_both", ErrUnavailable, "keys_max_staleness")
		// what was known to be revoked stays refused for good
		tb.revoked = map[string]bool{"file-app": true, "db-app": true}
		refused(t, tb, "tav_file", ErrUnauthenticated, "revoked")
		refused(t, tb, "tav_db", ErrUnauthenticated, "revoked")
		if errors.Is(ErrUnavailable, ErrUnauthenticated) {
			t.Error("unavailable is not unauthenticated")
		}
	})
}
