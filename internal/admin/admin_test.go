package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/bredda/tavian/internal/auth"
	"github.com/bredda/tavian/internal/config"
	"github.com/bredda/tavian/internal/docs"
	"github.com/bredda/tavian/internal/store"
	"github.com/bredda/tavian/internal/textdiff"
)

type fakeStore struct {
	mu        sync.Mutex
	changes   []store.AdminChange
	revisions []store.StoredRevision // oldest first
	active    string
	uses      map[string]store.TokenUse
	failOn    bool

	// API keys: those the database holds and those revoked
	dbKeys  map[string]bool
	revoked map[string]time.Time
}

var errDown = errors.New("database down")

func (f *fakeStore) RecordAdminChange(_ context.Context, c store.AdminChange) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failOn {
		return errDown
	}
	f.changes = append(f.changes, c)
	return nil
}

func (f *fakeStore) ListAdminChanges(_ context.Context, limit int, _ int64) ([]store.AdminChange, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failOn {
		return nil, 0, errDown
	}
	var out []store.AdminChange
	for i := len(f.changes) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, f.changes[i])
	}
	if len(out) < len(f.changes) { // more to read: the cursor of a real store
		return out, int64(len(f.changes) - len(out)), nil
	}
	return out, 0, nil
}

func (f *fakeStore) GetRevision(_ context.Context, id string) (store.StoredRevision, error) {
	if f.failOn {
		return store.StoredRevision{}, errDown
	}
	for _, r := range f.revisions {
		if r.ID == id {
			return r, nil
		}
	}
	return store.StoredRevision{}, store.ErrNotFound
}

func (f *fakeStore) ListRevisions(_ context.Context, limit int, _ int64) ([]store.StoredRevision, int64, error) {
	if f.failOn {
		return nil, 0, errDown
	}
	var out []store.StoredRevision
	for i := len(f.revisions) - 1; i >= 0 && len(out) < limit; i-- {
		r := f.revisions[i]
		r.YAML, r.Policies = nil, nil
		out = append(out, r)
	}
	if len(out) < len(f.revisions) {
		return out, out[len(out)-1].Seq, nil
	}
	return out, 0, nil
}

func (f *fakeStore) TokenUses(context.Context) (map[string]store.TokenUse, error) {
	if f.failOn {
		return nil, errDown
	}
	return f.uses, nil
}

func (f *fakeStore) ActiveRevision(context.Context) (store.Active, bool, error) {
	if f.failOn {
		return store.Active{}, false, errDown
	}
	return store.Active{Revision: f.active}, f.active != "", nil
}

func (f *fakeStore) RevokeAPIKey(_ context.Context, id string, inFile bool, c store.AdminChange) (store.Revocation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failOn {
		return store.Revocation{}, errDown
	}
	at, already := f.revoked[id]
	if !already {
		if !inFile && !f.dbKeys[id] {
			return store.Revocation{}, store.ErrNotFound
		}
		at = c.OccurredAt
		if f.revoked == nil {
			f.revoked = map[string]time.Time{}
		}
		f.revoked[id] = at
	}
	f.changes = append(f.changes, c)
	return store.Revocation{RevokedAt: at, Already: already, InDatabase: f.dbKeys[id]}, nil
}

// fakeControl lets a test decide what each operation does and sees what it was asked.
type fakeControl struct {
	reload   func(Actor) (Result, error)
	apply    func(Actor, ApplyRequest) (Result, error)
	rollback func(Actor, RollbackRequest) (Result, error)
	validate func(ApplyRequest) Validation

	who      Actor
	gotApply ApplyRequest
	gotRoll  RollbackRequest
	calls    int
}

func (c *fakeControl) Reload(_ context.Context, who Actor) (Result, error) {
	c.calls++
	c.who = who
	return c.reload(who)
}

func (c *fakeControl) Apply(_ context.Context, who Actor, r ApplyRequest) (Result, error) {
	c.calls++
	c.who, c.gotApply = who, r
	return c.apply(who, r)
}

func (c *fakeControl) Rollback(_ context.Context, who Actor, r RollbackRequest) (Result, error) {
	c.calls++
	c.who, c.gotRoll = who, r
	return c.rollback(who, r)
}

func (c *fakeControl) Validate(_ context.Context, r ApplyRequest) Validation {
	c.gotApply = r
	return c.validate(r)
}

const (
	secret  = "tavadm_test-secret"  // alice, admin
	secret2 = "tavadm_other-secret" // bob, admin
	secretO = "tavadm_operator-secret"
	secretA = "tavadm_auditor-secret"
)

type fixture struct {
	srv      *httptest.Server
	store    *fakeStore
	control  *fakeControl
	holder   *config.Holder
	uses     *Uses
	observed []string
	revoked  []string // what the running gateway was told to refuse
}

// Revoke makes the fixture the KeyRevoker of the API.
func (f *fixture) Revoke(id string) { f.revoked = append(f.revoked, id) }

func ok(rev string) func(Actor) (Result, error) {
	return func(Actor) (Result, error) { return Result{Revision: rev, Previous: "000000000000"}, nil }
}

// newFixture serves the API with two tokens (alice and bob) and a controller
// that does nothing unless a test says so.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{store: &fakeStore{}, holder: &config.Holder{}, control: &fakeControl{}}
	f.holder.Store(&config.Snapshot{
		Revision: "aaaaaaaaaaaa", Profile: "standard",
		AdminTokens: map[string]*config.AdminToken{
			auth.HashKey(secret):  {ID: "alice", Role: config.RoleAdmin},
			auth.HashKey(secret2): {ID: "bob", Role: config.RoleAdmin},
			auth.HashKey(secretO): {ID: "olivia", Role: config.RoleOperator},
			auth.HashKey(secretA): {ID: "aude", Role: config.RoleAuditor},
		},
		Keys: map[string]*config.APIKey{"hash-of-a-file-key": {ID: "file-key"}},
	})
	f.control.reload = ok("bbbbbbbbbbbb")
	f.control.apply = func(Actor, ApplyRequest) (Result, error) { return Result{Revision: "bbbbbbbbbbbb"}, nil }
	f.control.rollback = func(Actor, RollbackRequest) (Result, error) { return Result{Revision: "bbbbbbbbbbbb"}, nil }
	f.control.validate = func(ApplyRequest) Validation { return Validation{Valid: true, Applicable: true} }
	f.srv = f.serve(t, f.control)
	return f
}

func (f *fixture) serve(t *testing.T, c Controller) *httptest.Server {
	t.Helper()
	f.uses = NewUses()
	d := Deps{
		Snap: f.holder, Store: f.store, Log: slog.New(slog.DiscardHandler), Uses: f.uses, Keys: f,
		Observe: func(action, outcome string) { f.observed = append(f.observed, action+":"+outcome) },
		Now:     func() time.Time { return time.Date(2026, 10, 10, 12, 0, 0, 0, time.UTC) },
	}
	if c != nil {
		d.Control = c
	}
	mux := http.NewServeMux()
	Register(mux, d)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func (f *fixture) do(t *testing.T, method, path, token, body string) (*http.Response, string) {
	t.Helper()
	return f.doTo(t, f.srv, method, path, token, body, nil)
}

func (f *fixture) doTo(t *testing.T, srv *httptest.Server, method, path, token, body string, hdr map[string]string) (*http.Response, string) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, srv.URL+path, rd)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res, string(b)
}

func errCode(t *testing.T, body string) string {
	t.Helper()
	var e struct {
		Error struct{ Code string } `json:"error"`
	}
	if err := json.Unmarshal([]byte(body), &e); err != nil {
		t.Fatalf("body %q: %v", body, err)
	}
	return e.Error.Code
}

var allRoutes = []struct{ method, path string }{
	{"GET", "/admin/v1/whoami"}, {"GET", "/admin/v1/config"}, {"GET", "/admin/v1/tokens"}, {"GET", "/admin/v1/changes"},
	{"GET", "/admin/v1/config/revisions"}, {"GET", "/admin/v1/config/revisions/active"},
	{"GET", "/admin/v1/config/diff?from=active"},
	{"POST", "/admin/v1/config/validate"}, {"POST", "/admin/v1/config/reload"},
	{"POST", "/admin/v1/config/apply"}, {"POST", "/admin/v1/config/rollback"},
	{"POST", "/admin/v1/keys/file-key/revoke"},
}

func TestEveryRouteNeedsAnAdminToken(t *testing.T) {
	f := newFixture(t)
	for _, r := range allRoutes {
		for name, token := range map[string]string{"none": "", "unknown": "tavadm_nope", "an API key": "tav_" + strings.Repeat("a", 43)} {
			res, body := f.do(t, r.method, r.path, token, `{"base":"aaaaaaaaaaaa","revision":"aaaaaaaaaaaa","config":"x"}`)
			if res.StatusCode != http.StatusUnauthorized || errCode(t, body) != "unauthenticated" || res.Header.Get("WWW-Authenticate") != `Bearer realm="tavian-admin"` {
				t.Errorf("%s %s with %s: %d %s", r.method, r.path, name, res.StatusCode, body)
			}
		}
	}
	if f.control.calls != 0 || len(f.store.changes) != 0 {
		t.Errorf("a refused call reached the controller (%d) or left a record (%+v)", f.control.calls, f.store.changes)
	}
}

func TestDataPlaneCredentialsAreNotAdminTokens(t *testing.T) {
	f := newFixture(t)
	s := f.holder.Load()
	key := "tav_" + strings.Repeat("k", 43)
	s.Keys = map[string]*config.APIKey{auth.HashKey(key): {ID: "app", AllowedModels: []string{"*"}}}
	if res, _ := f.do(t, "GET", "/admin/v1/whoami", key, ""); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("an API key opened the admin API: %d", res.StatusCode)
	}
	// and the other way round: the data plane's authenticator does not know admin tokens
	r := httptest.NewRequest("GET", "/v1/models", nil)
	r.Header.Set("Authorization", "Bearer "+secret)
	if _, err := (auth.APIKeyAuthenticator{Snap: f.holder}).Authenticate(r); err == nil {
		t.Error("an admin token authenticated on the data plane")
	}
}

func TestNotServedWithoutTokens(t *testing.T) {
	f := newFixture(t)
	f.holder.Store(&config.Snapshot{Revision: "aaaaaaaaaaaa", AdminTokens: map[string]*config.AdminToken{}})
	for _, r := range allRoutes {
		if res, _ := f.do(t, r.method, r.path, secret, `{}`); res.StatusCode != http.StatusNotFound {
			t.Errorf("%s %s = %d, want 404 while no token is configured", r.method, r.path, res.StatusCode)
		}
	}
	if Enabled(&config.Holder{}) {
		t.Error("enabled without a snapshot")
	}
}

func TestWhoamiAndConfigShow(t *testing.T) {
	f := newFixture(t)
	res, body := f.do(t, "GET", "/admin/v1/whoami", secret2, "")
	if res.StatusCode != 200 || !strings.Contains(body, `"actor":"bob"`) || !strings.Contains(body, `"role":"admin"`) {
		t.Errorf("whoami: %d %s", res.StatusCode, body)
	}
	if res.Header.Get("X-Request-Id") == "" || res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("headers: %v", res.Header)
	}
	res, body = f.do(t, "GET", "/admin/v1/config", secret, "")
	if res.StatusCode != 200 || !strings.Contains(body, `"revision":"aaaaaaaaaaaa"`) || !strings.Contains(body, `"admin_tokens":4`) {
		t.Errorf("config: %d %s", res.StatusCode, body)
	}
	if strings.Contains(body, secret) || strings.Contains(body, auth.HashKey(secret)) {
		t.Errorf("config summary leaks a credential: %s", body)
	}
}

func TestAChangeIsHandedToTheControllerWithItsAuthor(t *testing.T) {
	f := newFixture(t)
	hdr := map[string]string{"X-Request-Id": "req-12345678"}
	res, body := f.doTo(t, f.srv, "POST", "/admin/v1/config/apply", secret2,
		`{"config":"profile: standard\n","policies":[{"name":"a.yaml","yaml":"x"}],"base":"aaaaaaaaaaaa"}`, hdr)
	if res.StatusCode != 200 || !strings.Contains(body, `"revision":"bbbbbbbbbbbb"`) || !strings.Contains(body, `"warnings":[]`) {
		t.Fatalf("apply: %d %s", res.StatusCode, body)
	}
	if f.control.who != (Actor{ID: "bob", RequestID: "req-12345678", Remote: "127.0.0.1"}) {
		t.Errorf("actor = %+v", f.control.who)
	}
	if g := f.control.gotApply; g.Config != "profile: standard\n" || g.Base != "aaaaaaaaaaaa" || len(g.Policies) != 1 || g.Policies[0] != (File{"a.yaml", "x"}) {
		t.Errorf("request = %+v", g)
	}
	if _, body := f.do(t, "POST", "/admin/v1/config/rollback", secret, `{"revision":"cccccccccccc","base":"aaaaaaaaaaaa"}`); !strings.Contains(body, "bbbbbbbbbbbb") ||
		f.control.gotRoll != (RollbackRequest{"cccccccccccc", "aaaaaaaaaaaa"}) || f.control.who.ID != "alice" {
		t.Errorf("rollback: %s %+v %+v", body, f.control.gotRoll, f.control.who)
	}
	if _, body := f.do(t, "POST", "/admin/v1/config/reload", secret, ""); !strings.Contains(body, "bbbbbbbbbbbb") {
		t.Errorf("reload: %s", body)
	}
	if strings.Join(f.observed, ",") != "config.apply:applied,config.rollback:applied,config.reload:applied" {
		t.Errorf("observed = %v", f.observed)
	}
	// the controller records what it applies: the API adds nothing on success
	if len(f.store.changes) != 0 {
		t.Errorf("the API wrote a record of its own: %+v", f.store.changes)
	}
}

func TestBadRequestsNeverReachTheController(t *testing.T) {
	f := newFixture(t)
	big := `{"config":"` + strings.Repeat("x", maxBody) + `","base":"aaaaaaaaaaaa"}`
	for name, c := range map[string]struct {
		path, body string
		status     int
		code       string
	}{
		"apply without base":   {"/admin/v1/config/apply", `{"config":"x"}`, 400, "invalid_request"},
		"apply unknown field":  {"/admin/v1/config/apply", `{"config":"x","base":"a","dry_run":true}`, 400, "invalid_request"},
		"apply not json":       {"/admin/v1/config/apply", `profile: x`, 400, "invalid_request"},
		"apply empty body":     {"/admin/v1/config/apply", ``, 400, "invalid_request"},
		"apply too large":      {"/admin/v1/config/apply", big, 413, "too_large"},
		"rollback no base":     {"/admin/v1/config/rollback", `{"revision":"cccccccccccc"}`, 400, "invalid_request"},
		"rollback bad id":      {"/admin/v1/config/rollback", `{"revision":"../etc","base":"aaaaaaaaaaaa"}`, 400, "invalid_request"},
		"rollback active":      {"/admin/v1/config/rollback", `{"revision":"active","base":"aaaaaaaaaaaa"}`, 400, "invalid_request"},
		"validate unknown key": {"/admin/v1/config/validate", `{"conf":"x"}`, 400, "invalid_request"},
	} {
		res, body := f.do(t, "POST", c.path, secret, c.body)
		if res.StatusCode != c.status || errCode(t, body) != c.code {
			t.Errorf("%s: %d %s", name, res.StatusCode, body)
		}
	}
	if f.control.calls != 0 || len(f.store.changes) != 0 || len(f.observed) != 0 {
		t.Errorf("a bad request had effects: calls=%d changes=%+v observed=%v", f.control.calls, f.store.changes, f.observed)
	}
}

func TestARefusedChangeIsRecordedWithItsCode(t *testing.T) {
	f := newFixture(t)
	f.control.apply = func(Actor, ApplyRequest) (Result, error) {
		return Result{}, &Rejection{Code: "invalid_configuration", Message: "models[0]: bad"}
	}
	res, body := f.do(t, "POST", "/admin/v1/config/apply", secret, `{"config":"x","base":"aaaaaaaaaaaa"}`)
	if res.StatusCode != http.StatusUnprocessableEntity || errCode(t, body) != "invalid_configuration" || !strings.Contains(body, "models[0]: bad") {
		t.Errorf("apply: %d %s", res.StatusCode, body)
	}
	if len(f.store.changes) != 1 {
		t.Fatalf("changes = %+v", f.store.changes)
	}
	c := f.store.changes[0]
	if c.Outcome != store.OutcomeRejected || c.Actor != "alice" || c.Action != ActionApply || !strings.Contains(string(c.Detail), "invalid_configuration") ||
		c.RequestID == "" || c.RemoteAddr != "127.0.0.1" || c.EventID == "" || !c.OccurredAt.Equal(time.Date(2026, 10, 10, 12, 0, 0, 0, time.UTC)) {
		t.Errorf("record = %+v", c)
	}
	// a rollback names the revision it wanted
	f.control.rollback = func(Actor, RollbackRequest) (Result, error) {
		return Result{}, &Rejection{Code: "credentials_would_return", Message: "x", Status: http.StatusConflict}
	}
	res, _ = f.do(t, "POST", "/admin/v1/config/rollback", secret2, `{"revision":"cccccccccccc","base":"aaaaaaaaaaaa"}`)
	if res.StatusCode != http.StatusConflict || len(f.store.changes) != 2 || f.store.changes[1].Target != "cccccccccccc" || f.store.changes[1].Actor != "bob" || f.store.changes[1].Action != ActionRollback {
		t.Errorf("rollback refusal: %d %+v", res.StatusCode, f.store.changes)
	}
	if strings.Join(f.observed, ",") != "config.apply:rejected,config.rollback:rejected" {
		t.Errorf("observed = %v", f.observed)
	}
	// a refusal still stands when the record of it cannot be written
	f.store.failOn = true
	if res, body = f.do(t, "POST", "/admin/v1/config/apply", secret, `{"config":"x","base":"aaaaaaaaaaaa"}`); res.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("refusal with the store down: %d %s", res.StatusCode, body)
	}
}

func TestAChangeThatCannotBeRecordedIsNotMade(t *testing.T) {
	f := newFixture(t)
	f.control.reload = func(Actor) (Result, error) { return Result{}, ErrAuditUnavailable }
	res, body := f.do(t, "POST", "/admin/v1/config/reload", secret, "")
	if res.StatusCode != http.StatusServiceUnavailable || errCode(t, body) != "audit_unavailable" {
		t.Errorf("reload: %d %s", res.StatusCode, body)
	}
	if len(f.store.changes) != 0 {
		t.Errorf("a record was written for a change that did not happen: %+v", f.store.changes)
	}
	if strings.Join(f.observed, ",") != "config.reload:audit_unavailable" {
		t.Errorf("observed = %v", f.observed)
	}
}

func TestAFailureOfTheGatewayIsNotARejection(t *testing.T) {
	f := newFixture(t)
	f.control.reload = func(Actor) (Result, error) { return Result{}, errors.New("database: connection refused") }
	res, body := f.do(t, "POST", "/admin/v1/config/reload", secret, "")
	if res.StatusCode != http.StatusServiceUnavailable || errCode(t, body) != "unavailable" || strings.Contains(body, "connection refused") {
		t.Errorf("reload: %d %s", res.StatusCode, body)
	}
	if len(f.store.changes) != 0 {
		t.Errorf("a failure that changed nothing was recorded as a change: %+v", f.store.changes)
	}
	if strings.Join(f.observed, ",") != "config.reload:failed" {
		t.Errorf("observed = %v", f.observed)
	}
}

func TestWithoutAControllerTheAPIOnlyReads(t *testing.T) {
	f := newFixture(t)
	srv := f.serve(t, nil)
	for _, p := range []string{"/admin/v1/config/reload", "/admin/v1/config/apply", "/admin/v1/config/rollback", "/admin/v1/config/validate"} {
		if res, _ := f.doTo(t, srv, "POST", p, secret, `{"config":"x","base":"a","revision":"cccccccccccc"}`, nil); res.StatusCode != http.StatusNotImplemented {
			t.Errorf("%s = %d", p, res.StatusCode)
		}
	}
	if res, _ := f.doTo(t, srv, "GET", "/admin/v1/whoami", secret, "", nil); res.StatusCode != 200 {
		t.Errorf("whoami = %d", res.StatusCode)
	}
}

func TestValidatePassesTheVerdictThrough(t *testing.T) {
	f := newFixture(t)
	f.control.validate = func(r ApplyRequest) Validation {
		return Validation{Valid: true, Applicable: false, Revision: "dddddddddddd", Reason: "restart_required: database"}
	}
	res, body := f.do(t, "POST", "/admin/v1/config/validate", secret, `{"config":"profile: x"}`)
	var v Validation
	if err := json.Unmarshal([]byte(body), &v); err != nil || res.StatusCode != 200 || !v.Valid || v.Applicable || v.Revision != "dddddddddddd" ||
		!strings.Contains(body, `"errors":[]`) || !strings.Contains(body, `"warnings":[]`) {
		t.Errorf("validate: %d %s", res.StatusCode, body)
	}
	if f.control.gotApply.Config != "profile: x" {
		t.Errorf("request = %+v", f.control.gotApply)
	}
	if len(f.store.changes) != 0 || len(f.observed) != 0 {
		t.Error("validating is not a change")
	}
}

func rev(id string, seq int64, yaml string, policies string) store.StoredRevision {
	return store.StoredRevision{
		Revision: store.Revision{ID: id, Profile: "standard", Version: "v", YAML: []byte(yaml), Policies: []byte(policies)},
		Seq:      seq, FirstLoadedAt: time.Date(2026, 10, int(seq), 8, 0, 0, 0, time.UTC),
	}
}

func TestRevisionsAreListedAndShown(t *testing.T) {
	f := newFixture(t)
	f.store.revisions = []store.StoredRevision{
		rev("111111111111", 1, "a: 1\n", ""),
		rev("222222222222", 2, "a: 2\n", `[{"name":"b.yaml","yaml":"YjogMQ=="},{"name":"a.yaml","yaml":"YTogMQ=="}]`),
	}
	f.store.active = "222222222222"
	res, body := f.do(t, "GET", "/admin/v1/config/revisions?limit=1", secret, "")
	var list struct {
		Revisions []revisionSummary
		Active    string
		Next      string
	}
	if err := json.Unmarshal([]byte(body), &list); err != nil || res.StatusCode != 200 || len(list.Revisions) != 1 ||
		list.Revisions[0].Revision != "222222222222" || !list.Revisions[0].Active || list.Active != "222222222222" || list.Next != "2" ||
		strings.Contains(body, "a: 2") {
		t.Fatalf("list: %d %s", res.StatusCode, body)
	}
	_, body = f.do(t, "GET", "/admin/v1/config/revisions", secret, "")
	if !strings.Contains(body, `"active":false`) || strings.Contains(body, `"next"`) {
		t.Errorf("full list: %s", body)
	}

	for _, id := range []string{"222222222222", "active"} {
		res, body = f.do(t, "GET", "/admin/v1/config/revisions/"+id, secret, "")
		var one revisionContent
		if err := json.Unmarshal([]byte(body), &one); err != nil || res.StatusCode != 200 || one.Revision != "222222222222" || !one.Active ||
			one.Config != "a: 2\n" || len(one.Policies) != 2 || one.Policies[0] != (File{"a.yaml", "a: 1"}) || one.Policies[1] != (File{"b.yaml", "b: 1"}) {
			t.Errorf("show %s: %d %s", id, res.StatusCode, body)
		}
	}
	if res, body = f.do(t, "GET", "/admin/v1/config/revisions/111111111111", secret, ""); !strings.Contains(body, `"active":false`) || !strings.Contains(body, `"policies":[]`) {
		t.Errorf("an old revision: %d %s", res.StatusCode, body)
	}
	if res, body = f.do(t, "GET", "/admin/v1/config/revisions/ffffffffffff", secret, ""); res.StatusCode != 404 || errCode(t, body) != "not_found" {
		t.Errorf("unknown: %d %s", res.StatusCode, body)
	}
	for _, id := range []string{"nope", "..%2F..%2Fetc", "222222222222x", "ACTIVE"} {
		if res, _ = f.do(t, "GET", "/admin/v1/config/revisions/"+id, secret, ""); res.StatusCode != 400 {
			t.Errorf("id %q = %d, want 400", id, res.StatusCode)
		}
	}
	// without any activation the running revision is the active one
	f.store.active = ""
	f.holder.Store(&config.Snapshot{Revision: "111111111111", AdminTokens: f.holder.Load().AdminTokens})
	if _, body = f.do(t, "GET", "/admin/v1/config/revisions/active", secret, ""); !strings.Contains(body, `"revision":"111111111111"`) {
		t.Errorf("active without a pointer: %s", body)
	}
	f.store.revisions[1].Policies = []byte(`not json`)
	if res, body = f.do(t, "GET", "/admin/v1/config/revisions/222222222222", secret, ""); res.StatusCode != 500 || errCode(t, body) != "corrupt_revision" {
		t.Errorf("corrupt policies: %d %s", res.StatusCode, body)
	}
	f.store.failOn = true
	for _, p := range []string{"/admin/v1/config/revisions", "/admin/v1/config/revisions/active", "/admin/v1/config/revisions/111111111111"} {
		if res, body = f.do(t, "GET", p, secret, ""); res.StatusCode != 503 || strings.Contains(body, "database down") {
			t.Errorf("%s with the store down: %d %s", p, res.StatusCode, body)
		}
	}
}

func TestDiffBetweenRevisions(t *testing.T) {
	f := newFixture(t)
	f.store.revisions = []store.StoredRevision{
		rev("111111111111", 1, "a: 1\nb: 2\n", `[{"name":"keep.yaml","yaml":"eA=="},{"name":"gone.yaml","yaml":"eQ=="},{"name":"edit.yaml","yaml":"bzE="}]`),
		rev("222222222222", 2, "a: 1\nb: 3\n", `[{"name":"keep.yaml","yaml":"eA=="},{"name":"new.yaml","yaml":"bg=="},{"name":"edit.yaml","yaml":"bzI="}]`),
	}
	f.store.active = "222222222222"
	res, body := f.do(t, "GET", "/admin/v1/config/diff?from=111111111111", secret, "")
	var d struct {
		From, To string
		Files    []textdiff.FileDiff
	}
	if err := json.Unmarshal([]byte(body), &d); err != nil || res.StatusCode != 200 || d.From != "111111111111" || d.To != "222222222222" {
		t.Fatalf("diff: %d %s", res.StatusCode, body)
	}
	got := map[string]string{}
	for _, fd := range d.Files {
		got[fd.Name] = fd.Status
	}
	want := map[string]string{"tavian.yaml": "modified", "policies/edit.yaml": "modified", "policies/gone.yaml": "removed", "policies/new.yaml": "added"}
	if len(got) != len(want) {
		t.Fatalf("files = %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	if d.Files[0].Name != "tavian.yaml" || !strings.Contains(d.Files[0].Diff, "-b: 2\n+b: 3\n") {
		t.Errorf("first file: %+v", d.Files[0])
	}
	// the same revision twice: nothing differs
	if _, body = f.do(t, "GET", "/admin/v1/config/diff?from=active&to=222222222222", secret, ""); !strings.Contains(body, `"files":[]`) {
		t.Errorf("identical: %s", body)
	}
	for _, q := range []string{"", "from=nope", "from=111111111111&to=nope"} {
		if res, _ = f.do(t, "GET", "/admin/v1/config/diff?"+q, secret, ""); res.StatusCode != 400 {
			t.Errorf("?%s = %d, want 400", q, res.StatusCode)
		}
	}
	if res, _ = f.do(t, "GET", "/admin/v1/config/diff?from=ffffffffffff", secret, ""); res.StatusCode != 404 {
		t.Errorf("unknown revision = %d", res.StatusCode)
	}
}

func TestChangesListsWhatHappened(t *testing.T) {
	f := newFixture(t)
	f.store.changes = []store.AdminChange{{EventID: "e1", Actor: "alice"}, {EventID: "e2", Actor: "bob"}}
	res, body := f.do(t, "GET", "/admin/v1/changes?limit=10", secret, "")
	var out struct {
		Changes []store.AdminChange `json:"changes"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil || res.StatusCode != 200 || len(out.Changes) != 2 || out.Changes[0].Actor != "bob" {
		t.Fatalf("changes: %d %s", res.StatusCode, body)
	}
	if strings.Contains(body, `"next"`) {
		t.Errorf("the last page offers a next page: %s", body)
	}
	if _, body := f.do(t, "GET", "/admin/v1/changes?limit=1", secret, ""); !strings.Contains(body, `"next":"1"`) {
		t.Errorf("a page that is not the last has no next: %s", body)
	}
	for _, q := range []string{"limit=0", "limit=501", "limit=x", "before=0", "before=x"} {
		for _, p := range []string{"/admin/v1/changes?", "/admin/v1/config/revisions?"} {
			if res, _ := f.do(t, "GET", p+q, secret, ""); res.StatusCode != http.StatusBadRequest {
				t.Errorf("%s%s = %d, want 400", p, q, res.StatusCode)
			}
		}
	}
	f.store.failOn = true
	if res, body := f.do(t, "GET", "/admin/v1/changes", secret, ""); res.StatusCode != http.StatusServiceUnavailable || strings.Contains(body, "database down") {
		t.Errorf("store down: %d %s", res.StatusCode, body)
	}
}

func TestEmptyHistoryIsAnEmptyList(t *testing.T) {
	f := newFixture(t)
	f.store.changes = nil
	if _, body := f.do(t, "GET", "/admin/v1/changes", secret, ""); !strings.Contains(body, `"changes":[]`) {
		t.Errorf("body = %s", body)
	}
}

func TestAuthenticationFailureIsLoggedWithoutTheCredential(t *testing.T) {
	var logs bytes.Buffer
	f := newFixture(t)
	mux := http.NewServeMux()
	Register(mux, Deps{Snap: f.holder, Store: f.store, Log: slog.New(slog.NewTextHandler(&logs, nil))})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	req, _ := http.NewRequest("GET", srv.URL+"/admin/v1/whoami", nil)
	req.Header.Set("Authorization", "Bearer tavadm_guess-me-please")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if !strings.Contains(logs.String(), "admin authentication failed") || strings.Contains(logs.String(), "guess-me-please") {
		t.Errorf("log = %s", logs.String())
	}
}

// who may call what, written out once more here so that a mistake in the
// table of routes cannot hide behind itself
var expectedAccess = map[string]map[config.Role]bool{
	"GET /admin/v1/whoami":                {config.RoleAdmin: true, config.RoleOperator: true, config.RoleAuditor: true},
	"GET /admin/v1/tokens":                {config.RoleAdmin: true, config.RoleOperator: true, config.RoleAuditor: true},
	"GET /admin/v1/config":                {config.RoleAdmin: true, config.RoleOperator: true, config.RoleAuditor: true},
	"GET /admin/v1/changes":               {config.RoleAdmin: true, config.RoleOperator: true, config.RoleAuditor: true},
	"GET /admin/v1/config/revisions":      {config.RoleAdmin: true, config.RoleOperator: true, config.RoleAuditor: true},
	"GET /admin/v1/config/revisions/{id}": {config.RoleAdmin: true, config.RoleOperator: true, config.RoleAuditor: true},
	"GET /admin/v1/config/diff":           {config.RoleAdmin: true, config.RoleOperator: true, config.RoleAuditor: true},
	"POST /admin/v1/config/validate":      {config.RoleAdmin: true, config.RoleOperator: true},
	"POST /admin/v1/config/reload":        {config.RoleAdmin: true, config.RoleOperator: true},
	"POST /admin/v1/config/apply":         {config.RoleAdmin: true},
	"POST /admin/v1/config/rollback":      {config.RoleAdmin: true},
	"POST /admin/v1/keys/{id}/revoke":     {config.RoleAdmin: true},
}

var tokenOf = map[config.Role]string{config.RoleAdmin: secret, config.RoleOperator: secretO, config.RoleAuditor: secretA}

func TestEveryRouteChecksTheRole(t *testing.T) {
	f := newFixture(t)
	if got := len(Routes()); got != len(expectedAccess) {
		t.Fatalf("%d routes, %d expectations: every route must be written in expectedAccess", got, len(expectedAccess))
	}
	for _, rt := range Routes() {
		key := rt.Method + " " + rt.Path
		want, ok := expectedAccess[key]
		if !ok {
			t.Errorf("%s has no expectation", key)
			continue
		}
		path := strings.Replace(rt.Path, "{id}", "active", 1)
		if strings.HasSuffix(path, "/diff") {
			path += "?from=active"
		}
		for _, role := range []config.Role{config.RoleAdmin, config.RoleOperator, config.RoleAuditor} {
			before := f.control.calls
			res, body := f.do(t, rt.Method, path, tokenOf[role], `{"config":"x","base":"aaaaaaaaaaaa","revision":"bbbbbbbbbbbb"}`)
			if forbidden := res.StatusCode == http.StatusForbidden; forbidden == want[role] {
				t.Errorf("%s as %s: %d %s, allowed should be %v", key, role, res.StatusCode, body, want[role])
			}
			if res.StatusCode == http.StatusForbidden {
				if errCode(t, body) != "forbidden" || !strings.Contains(body, string(role)) {
					t.Errorf("%s as %s: %s", key, role, body)
				}
				if f.control.calls != before {
					t.Errorf("%s as %s: the controller was called by a token that may not", key, role)
				}
			}
			if res.StatusCode == http.StatusUnauthorized {
				t.Errorf("%s as %s: unauthenticated", key, role)
			}
		}
	}
	// what each role holds is what the permissions say, and nothing is held by a stranger
	if Allows("", PermRead) || Allows("root", PermRead) || Allows(config.RoleAuditor, PermOperate) || Allows(config.RoleOperator, PermChange) {
		t.Error("a permission is held by a role that should not have it")
	}
}

func TestEveryOperationOfTheDescriptionIsARouteWithARole(t *testing.T) {
	mux := http.NewServeMux()
	docs.RegisterAdmin(mux, "test", func() bool { return true })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	res, err := http.Get(srv.URL + "/admin/v1/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var doc struct {
		Paths map[string]map[string]struct {
			Responses    map[string]any `yaml:"responses"`
			RequiredRole string         `yaml:"x-required-role"`
		} `yaml:"paths"`
	}
	if err := yaml.NewDecoder(res.Body).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	routes := map[string]RouteInfo{}
	for _, rt := range Routes() {
		routes[rt.Method+" "+rt.Path] = rt
	}
	seen := 0
	for path, ops := range doc.Paths {
		for method, op := range ops {
			key := strings.ToUpper(method) + " " + path
			rt, ok := routes[key]
			if !ok {
				t.Errorf("%s is in the description but is not a route", key)
				continue
			}
			// the role the description names is the lowest one that holds the permission
			lowest := map[Permission]string{PermRead: "auditor", PermOperate: "operator", PermChange: "admin"}[rt.Permission]
			if op.RequiredRole != lowest {
				t.Errorf("%s: the description says it needs %q, the route needs %s (%q)", key, op.RequiredRole, rt.Permission, lowest)
			}
			seen++
			if _, has := op.Responses["403"]; !has {
				t.Errorf("%s: every call can be refused for its role, the description should say so", key)
			}
		}
	}
	if seen != len(routes) {
		t.Errorf("the description has %d operations, the API %d routes", seen, len(routes))
	}
}

func TestAnAttemptToChangeWithoutTheRoleIsRecorded(t *testing.T) {
	f := newFixture(t)
	for _, c := range []struct {
		path, token, actor string
		role               config.Role
	}{
		{"/admin/v1/config/apply", secretO, "olivia", config.RoleOperator},
		{"/admin/v1/config/rollback", secretA, "aude", config.RoleAuditor},
		{"/admin/v1/config/reload", secretA, "aude", config.RoleAuditor},
	} {
		if res, _ := f.do(t, "POST", c.path, c.token, `{"config":"x","base":"aaaaaaaaaaaa","revision":"bbbbbbbbbbbb"}`); res.StatusCode != http.StatusForbidden {
			t.Fatalf("%s as %s = %d", c.path, c.actor, res.StatusCode)
		}
		last := f.store.changes[len(f.store.changes)-1]
		if last.Actor != c.actor || last.Outcome != store.OutcomeRejected || !strings.Contains(string(last.Detail), `"forbidden"`) ||
			!strings.Contains(string(last.Detail), string(c.role)) || last.RemoteAddr != "127.0.0.1" || last.RequestID == "" {
			t.Errorf("%s: record = %+v", c.path, last)
		}
	}
	if len(f.store.changes) != 3 || f.control.calls != 0 {
		t.Errorf("%d records, %d controller calls", len(f.store.changes), f.control.calls)
	}
	// looking is not changing: a refused read or check leaves no record, only a count
	n := len(f.store.changes)
	f.do(t, "POST", "/admin/v1/config/validate", secretA, `{"config":"x"}`)
	if len(f.store.changes) != n {
		t.Error("a refused check was recorded as a change")
	}
	if got := strings.Join(f.observed, ","); got != "config.apply:forbidden,config.rollback:forbidden,config.reload:forbidden,config.validate:forbidden" {
		t.Errorf("observed = %s", got)
	}
	// and a refusal stands when the record cannot be written
	f.store.failOn = true
	if res, _ := f.do(t, "POST", "/admin/v1/config/apply", secretO, `{"config":"x","base":"aaaaaaaaaaaa"}`); res.StatusCode != http.StatusForbidden {
		t.Errorf("with the store down: %d", res.StatusCode)
	}
}

func TestTheRolesCanDoWhatTheyMay(t *testing.T) {
	f := newFixture(t)
	// an operator reloads and checks, and reads
	if res, body := f.do(t, "POST", "/admin/v1/config/reload", secretO, ""); res.StatusCode != 200 || f.control.who.ID != "olivia" {
		t.Errorf("operator reload: %d %s (%+v)", res.StatusCode, body, f.control.who)
	}
	if res, _ := f.do(t, "POST", "/admin/v1/config/validate", secretO, `{"config":"x"}`); res.StatusCode != 200 {
		t.Errorf("operator validate: %d", res.StatusCode)
	}
	// an auditor reads, whoever the history is about
	f.store.changes = []store.AdminChange{{EventID: "e1", Actor: "alice"}}
	if res, body := f.do(t, "GET", "/admin/v1/changes", secretA, ""); res.StatusCode != 200 || !strings.Contains(body, "alice") {
		t.Errorf("auditor changes: %d %s", res.StatusCode, body)
	}
	if res, body := f.do(t, "GET", "/admin/v1/whoami", secretA, ""); !strings.Contains(body, `"role":"auditor"`) || res.StatusCode != 200 {
		t.Errorf("auditor whoami: %d %s", res.StatusCode, body)
	}
}

func TestTokensAreListedWithTheirExpiryAndUse(t *testing.T) {
	f := newFixture(t)
	f.holder.Store(&config.Snapshot{Revision: "aaaaaaaaaaaa", AdminTokens: map[string]*config.AdminToken{
		auth.HashKey(secret):       {ID: "alice", Role: config.RoleAdmin, ExpiresAt: t0.Add(24 * time.Hour)},
		auth.HashKey(secretA):      {ID: "aude", Role: config.RoleAuditor},
		auth.HashKey("tavadm_old"): {ID: "old", Role: config.RoleOperator, ExpiresAt: t0.Add(-time.Hour)},
	}})
	// written earlier, and not written yet
	f.store.uses = map[string]store.TokenUse{
		"alice": {TokenID: "alice", Uses: 10, LastUsedAt: t0.Add(-time.Hour), LastRemote: "10.0.0.1"},
		"gone":  {TokenID: "gone", Uses: 5, LastUsedAt: t0.Add(-time.Hour)},
	}
	res, body := f.do(t, "GET", "/admin/v1/tokens", secretA, "")
	var out struct{ Tokens []tokenInfo }
	if err := json.Unmarshal([]byte(body), &out); err != nil || res.StatusCode != 200 || len(out.Tokens) != 3 {
		t.Fatalf("tokens: %d %s", res.StatusCode, body)
	}
	by := map[string]tokenInfo{}
	for _, ti := range out.Tokens {
		by[ti.ID] = ti
	}
	if out.Tokens[0].ID != "alice" || out.Tokens[1].ID != "aude" || out.Tokens[2].ID != "old" {
		t.Errorf("not sorted by id: %v", out.Tokens)
	}
	if _, listed := by["gone"]; listed {
		t.Error("a token that left the configuration is still listed")
	}
	al := by["alice"]
	if al.Role != config.RoleAdmin || al.Expired || al.ExpiresAt == nil || !al.ExpiresAt.Equal(t0.Add(24*time.Hour)) {
		t.Errorf("alice = %+v", al)
	}
	if !by["old"].Expired || by["aude"].ExpiresAt != nil || by["aude"].Expired {
		t.Errorf("expiry: old=%+v aude=%+v", by["old"], by["aude"])
	}
	// alice made no call yet: what was written earlier is all there is
	if al.Uses != 10 || al.LastUsedAt == nil || !al.LastUsedAt.Equal(t0.Add(-time.Hour)) || al.LastRemote != "10.0.0.1" {
		t.Errorf("alice before calling = %+v", al)
	}
	res, body = f.do(t, "GET", "/admin/v1/tokens", secret, "")
	_ = res
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err)
	}
	for _, ti := range out.Tokens {
		by[ti.ID] = ti
	}
	if al = by["alice"]; al.Uses != 11 || al.LastUsedAt == nil || !al.LastUsedAt.Equal(t0) || al.LastRemote != "127.0.0.1" {
		t.Errorf("alice after calling: %+v", al)
	}
	if aude := by["aude"]; aude.Uses != 1 || aude.LastUsedAt == nil {
		t.Errorf("aude: %+v", aude)
	}
	if strings.Contains(body, auth.HashKey(secret)) || strings.Contains(body, "hash") || strings.Contains(body, secret) {
		t.Errorf("the listing shows a secret: %s", body)
	}
	f.store.failOn = true
	if res, body := f.do(t, "GET", "/admin/v1/tokens", secret, ""); res.StatusCode != 503 || strings.Contains(body, "database down") {
		t.Errorf("store down: %d %s", res.StatusCode, body)
	}
}

func TestOnlyAuthenticatedCallsAreCounted(t *testing.T) {
	f := newFixture(t)
	f.do(t, "GET", "/admin/v1/whoami", "tavadm_guess", "")
	f.do(t, "GET", "/admin/v1/whoami", "", "")
	f.do(t, "GET", "/admin/v1/whoami", secret, "")
	f.do(t, "POST", "/admin/v1/config/apply", secretA, `{}`) // refused for its role: the token was used
	p := f.uses.Pending()
	if len(p) != 2 || p["alice"].Uses != 1 || p["aude"].Uses != 1 {
		t.Errorf("pending = %+v", p)
	}
}

func TestAnExpiredTokenIsRefusedLikeAnUnknownOne(t *testing.T) {
	f := newFixture(t)
	f.holder.Store(&config.Snapshot{Revision: "aaaaaaaaaaaa", AdminTokens: map[string]*config.AdminToken{
		auth.HashKey(secret):     {ID: "alice", Role: config.RoleAdmin},
		auth.HashKey("tavadm_x"): {ID: "stale", Role: config.RoleAdmin, ExpiresAt: t0}, // expires at this very instant
		auth.HashKey("tavadm_y"): {ID: "fresh", Role: config.RoleAdmin, ExpiresAt: t0.Add(time.Nanosecond)},
	}})
	r1, b1 := f.do(t, "GET", "/admin/v1/whoami", "tavadm_x", "")
	r2, b2 := f.do(t, "GET", "/admin/v1/whoami", "tavadm_nope", "")
	if r1.StatusCode != 401 || r2.StatusCode != 401 || b1 != b2 || r1.Header.Get("WWW-Authenticate") != r2.Header.Get("WWW-Authenticate") {
		t.Errorf("expired %d %s / unknown %d %s: the caller must not be able to tell", r1.StatusCode, b1, r2.StatusCode, b2)
	}
	if res, _ := f.do(t, "GET", "/admin/v1/whoami", "tavadm_y", ""); res.StatusCode != 200 {
		t.Errorf("a token that has not expired yet: %d", res.StatusCode)
	}
	if p := f.uses.Pending(); p["stale"].Uses != 0 {
		t.Errorf("a refused token was counted as used: %+v", p)
	}
}

func TestARemovedTokenIsRefusedAtOnce(t *testing.T) {
	f := newFixture(t)
	if res, _ := f.do(t, "GET", "/admin/v1/whoami", secretO, ""); res.StatusCode != 200 {
		t.Fatalf("operator: %d", res.StatusCode)
	}
	s := f.holder.Load()
	next := *s
	next.AdminTokens = map[string]*config.AdminToken{}
	for h, tk := range s.AdminTokens {
		if tk.ID != "olivia" {
			next.AdminTokens[h] = tk
		}
	}
	f.holder.Store(&next) // what applying or reloading a configuration does
	if res, _ := f.do(t, "GET", "/admin/v1/whoami", secretO, ""); res.StatusCode != 401 {
		t.Errorf("a removed token still works: %d", res.StatusCode)
	}
	if res, _ := f.do(t, "GET", "/admin/v1/whoami", secret, ""); res.StatusCode != 200 {
		t.Errorf("the others stopped working: %d", res.StatusCode)
	}
}
