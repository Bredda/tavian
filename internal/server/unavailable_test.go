package server

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/bredda/tavian/internal/auth"
)

type cannotTell struct{}

func (cannotTell) Authenticate(*http.Request) (*auth.Identity, error) {
	return nil, fmt.Errorf("%w: the keys are too old", auth.ErrUnavailable)
}

// A credential the gateway cannot check is not a wrong credential: the caller
// is told to try again, and nothing else.
func TestACredentialThatCannotBeCheckedIsA503(t *testing.T) {
	f := newFixtureSink(t, 1<<20, nil, func(d *Deps) { d.Auth = cannotTell{} })
	for _, c := range []struct{ method, path, body string }{
		{"GET", "/v1/models", ""},
		{"POST", "/v1/chat/completions", `{"model":"m","messages":[{"role":"user","content":"hi"}]}`},
	} {
		req, _ := http.NewRequest(c.method, f.gw.URL+c.path, strings.NewReader(c.body))
		req.Header.Set("Authorization", "Bearer "+f.key)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if res.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(body), `"code":"auth_unavailable"`) ||
			res.Header.Get("Retry-After") == "" || strings.Contains(string(body), "too old") {
			t.Errorf("%s: %d %s (Retry-After %q)", c.path, res.StatusCode, body, res.Header.Get("Retry-After"))
		}
	}
}
