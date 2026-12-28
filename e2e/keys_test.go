//go:build e2e

package e2e

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/bredda/tavian/internal/auth"
	"github.com/bredda/tavian/internal/store"
	"github.com/bredda/tavian/internal/store/storetest"
)

// Two gateways on one database: a key created in the database works on both,
// and revoking a key through one of them, of the file or of the database, cuts
// it on both without a reload (docs/API_KEYS.md).
func TestRevocationAcrossTwoGateways(t *testing.T) {
	st, dbURL := storetest.New(t)
	root := repoRoot(t)
	dir := t.TempDir()
	bin := filepath.Join(dir, "tavian")
	build(t, root, bin)
	onprem, partner := newBackend(t, "on-prem"), newBackend(t, "partner-eu")
	copyPolicies(t, root, dir)

	first := &gateway{t: t, bin: bin, dbURL: dbURL, data: freeAddr(t), admin: freeAddr(t), log: filepath.Join(dir, "first.log")}
	token, hash, err := auth.GenerateAdminToken()
	if err != nil {
		t.Fatal(err)
	}
	first.cfg = demoConfig(t, root, dir, onprem, partner, first.data, first.admin, []any{map[string]any{"id": "e2e-admin", "role": "admin", "hash": hash}})
	if out, code := first.tavian("audit-keygen", "-out", filepath.Join(dir, "audit.key")); code != 0 {
		t.Fatalf("audit-keygen: %s", out)
	}
	first.start()

	// the second runs the same configuration on other ports
	second := &gateway{t: t, bin: bin, dbURL: dbURL, data: freeAddr(t), admin: freeAddr(t), log: filepath.Join(dir, "second.log")}
	raw, err := os.ReadFile(first.cfg)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg["listen"] = map[string]any{"data": second.data, "admin": second.admin}
	cfg["database"] = map[string]any{"url_env": "TAVIAN_DATABASE_URL", "spool_dir": filepath.Join(dir, "spool-second")}
	out, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	second.cfg = filepath.Join(dir, "second.yaml")
	if err := os.WriteFile(second.cfg, out, 0o600); err != nil {
		t.Fatal(err)
	}
	second.start()

	dbKey, _, err := auth.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	err = st.CreateAPIKey(context.Background(),
		store.APIKey{ID: "e2e-db-key", Team: "demo-team", Application: "e2e", AllowedModels: []string{"*"}, MaxClassification: "internal", CreatedAt: now, CreatedBy: "e2e"},
		store.APIKeySecret{Hash: auth.HashKey(dbKey), KeyID: "e2e-db-key"},
		store.AdminChange{EventID: "e2e-create-key", OccurredAt: now, Actor: "e2e", Action: "apikey.create", Target: "e2e-db-key", Outcome: store.OutcomeApplied})
	if err != nil {
		t.Fatal(err)
	}

	// within the bound of the documentation: the poll interval, and some slack
	// for a loaded machine
	await := func(g *gateway, key string, status int) {
		t.Helper()
		deadline := time.Now().Add(15 * time.Second)
		for {
			r := g.chat(key, "demo-shared", "Summarise the notes")
			if r.status == status {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("status %d (%s), want %d\n%s", r.status, r.code, status, g.logs())
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	for _, g := range []*gateway{first, second} {
		await(g, dbKey, http.StatusOK)
		await(g, demoKey, http.StatusOK)
	}

	for _, c := range []struct{ id, key string }{{"e2e-db-key", dbKey}, {"demo", demoKey}} {
		id := c.id
		if id == "demo" {
			id = fileKeyID(t, first.cfg, demoKey)
		}
		status, body := first.adminCall(http.MethodPost, "/admin/v1/keys/"+id+"/revoke", token, "")
		if status != http.StatusOK {
			t.Fatalf("revoke %s: %d %s", id, status, body)
		}
		// the gateway that served the revocation refuses at once
		if r := first.chat(c.key, "demo-shared", "Summarise the notes"); r.status != http.StatusUnauthorized {
			t.Errorf("%s on the gateway that revoked it: %d, want 401", id, r.status)
		}
		await(second, c.key, http.StatusUnauthorized)
	}
	for _, line := range []string{"tavian_api_keys_revoked 2", "tavian_api_keys_database 1", "tavian_api_keys_database_read_age_seconds "} {
		if m := second.metrics(); !strings.Contains(m, line) {
			t.Errorf("metrics lack %q:\n%s", line, grepMetrics(m, "tavian_api_keys"))
		}
	}
	// the others keep working, and a reload does not bring a revoked key back
	await(second, financeKey, http.StatusOK)
	if status, body := first.adminCall(http.MethodPost, "/admin/v1/config/reload", token, ""); status != http.StatusOK {
		t.Fatalf("reload: %d %s", status, body)
	}
	if r := first.chat(demoKey, "demo-shared", "Summarise the notes"); r.status != http.StatusUnauthorized {
		t.Errorf("after a reload: %d, want 401", r.status)
	}
	// and after a restart
	if err := second.stop(); err != nil {
		t.Fatalf("stop: %v\n%s", err, second.logs())
	}
	second.stopped = false
	second.start()
	if r := second.chat(demoKey, "demo-shared", "Summarise the notes"); r.status != http.StatusUnauthorized {
		t.Errorf("after a restart: %d, want 401", r.status)
	}
	if !strings.Contains(second.logs(), "revoked and refused") {
		t.Errorf("the revoked key of the file is not named at startup:\n%s", second.logs())
	}
	for _, g := range []*gateway{first, second} {
		if logs := g.logs(); strings.Contains(logs, dbKey) || strings.Contains(logs, demoKey) || strings.Contains(logs, auth.HashKey(dbKey)) {
			t.Error("a key or its hash is in the logs")
		}
		if err := g.stop(); err != nil {
			t.Errorf("stop: %v\n%s", err, g.logs())
		}
	}
}

// fileKeyID is the id under which the configuration file lists this key.
func fileKeyID(t *testing.T, path, key string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		APIKeys []struct {
			ID   string `yaml:"id"`
			Hash string `yaml:"hash"`
		} `yaml:"api_keys"`
	}
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	for _, k := range cfg.APIKeys {
		if k.Hash == "sha256:"+auth.HashKey(key) {
			return k.ID
		}
	}
	t.Fatal("the demo key is not in the configuration")
	return ""
}
