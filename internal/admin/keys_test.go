package admin

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/bredda/tavian/internal/store"
)

const revokeFileKey = "/admin/v1/keys/file-key/revoke"

func TestAKeyOfTheFileOrOfTheDatabaseIsRevokedAndRecorded(t *testing.T) {
	f := newFixture(t)
	f.store.dbKeys = map[string]bool{"db-key": true}
	for _, id := range []string{"file-key", "db-key"} {
		res, body := f.do(t, "POST", "/admin/v1/keys/"+id+"/revoke", secret, "")
		if res.StatusCode != http.StatusOK || !strings.Contains(body, `"id":"`+id+`"`) ||
			!strings.Contains(body, `"revoked_at":"2026-10-10T12:00:00Z"`) || !strings.Contains(body, `"already_revoked":false`) {
			t.Fatalf("%s: %d %s", id, res.StatusCode, body)
		}
		last := f.store.changes[len(f.store.changes)-1]
		if last.Actor != "alice" || last.Action != "apikey.revoke" || last.Target != id || last.Outcome != store.OutcomeApplied ||
			last.RequestID == "" || last.RemoteAddr != "127.0.0.1" || last.EventID == "" {
			t.Errorf("%s: record = %+v", id, last)
		}
	}
	// the running gateway was told, before the answers
	if !slices.Equal(f.revoked, []string{"file-key", "db-key"}) {
		t.Errorf("refused by this gateway: %v", f.revoked)
	}
	if res, body := f.do(t, "POST", revokeFileKey, secret2, ""); res.StatusCode != 200 || !strings.Contains(body, `"already_revoked":true`) {
		t.Errorf("again: %d %s", res.StatusCode, body)
	}
	if got := f.observed[len(f.observed)-1]; got != "apikey.revoke:applied" {
		t.Errorf("observed %s", got)
	}
}

func TestARevocationThatIsNotMadeChangesNothing(t *testing.T) {
	f := newFixture(t)

	res, body := f.do(t, "POST", "/admin/v1/keys/no-such-key/revoke", secret, "")
	if res.StatusCode != http.StatusNotFound || errCode(t, body) != "not_found" {
		t.Fatalf("unknown key: %d %s", res.StatusCode, body)
	}
	if n := len(f.store.changes); n != 1 || f.store.changes[0].Outcome != store.OutcomeRejected || f.store.changes[0].Target != "no-such-key" {
		t.Errorf("the attempt should be recorded as rejected: %+v", f.store.changes)
	}

	if res, body := f.do(t, "POST", "/admin/v1/keys/Not%20An%20Id/revoke", secret, ""); res.StatusCode != http.StatusBadRequest {
		t.Errorf("invalid id: %d %s", res.StatusCode, body)
	}

	for _, token := range []string{secretO, secretA} {
		if res, _ := f.do(t, "POST", revokeFileKey, token, ""); res.StatusCode != http.StatusForbidden {
			t.Errorf("without the role: %d", res.StatusCode)
		}
	}

	f.store.failOn = true
	res, body = f.do(t, "POST", revokeFileKey, secret, "")
	if res.StatusCode != http.StatusServiceUnavailable || errCode(t, body) != "unavailable" {
		t.Errorf("database down: %d %s", res.StatusCode, body)
	}
	if len(f.revoked) != 0 {
		t.Errorf("the gateway was told to refuse %v although nothing was revoked", f.revoked)
	}
}
