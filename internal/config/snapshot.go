package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/bredda/tavian/internal/cost"
	"github.com/bredda/tavian/internal/inspect"
	"github.com/bredda/tavian/internal/policy"
	"github.com/bredda/tavian/internal/quota"
)

// Snapshot is an immutable, validated view of the configuration, identified by
// a revision. Every decision and usage event references the revision it was
// produced under. Never mutate a Snapshot after Compile returns.
type Snapshot struct {
	Revision string
	LoadedAt time.Time
	Profile  Profile
	Limits   LimitsConfig
	// OIDC is the identity-provider configuration; Mappings in it are what a
	// reload may change. Zero value (empty Issuer) means OIDC is off.
	OIDC OIDCConfig
	// DocsEnabled says whether the API reference is served.
	DocsEnabled bool
	// Inspector inspects request content; never nil.
	Inspector *inspect.Engine
	// Policy decides what may happen to a request; never nil (at least the
	// built-in baseline). PolicySources are the files it was built from.
	Policy        *policy.Engine
	PolicySources []policy.Source
	// Warnings are problems that do not stop the configuration from loading.
	Warnings []string
	// Quota says how tokens are reserved against the quotas the policies set.
	Quota QuotaConfig

	Backends map[string]*Backend
	Models   map[string]*Model
	// ModelNames is Models' keys, sorted, for stable listings.
	ModelNames []string
	// Keys indexes API keys by the hex SHA-256 of the key.
	Keys map[string]*APIKey
	// AdminTokens indexes the administration API's tokens by the hex SHA-256
	// of the token. Empty: the API is not served.
	AdminTokens map[string]*AdminToken
	// Endpoints is the egress allow-list: "host:port" -> destination class.
	Endpoints map[string]DestinationClass
}

func validIntensity(v float64) bool { return v >= 0 && v <= cost.MaxIntensity && v == v }

var idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

// ValidID says whether s can be the id of a configured object: a backend, a
// key, a token.
func ValidID(s string) bool { return idPattern.MatchString(s) }

// EndpointKey normalises a backend URL to the "host:port" form the egress
// guard matches on.
func EndpointKey(u *url.URL) string {
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

// Compile validates cfg and builds a Snapshot. raw is the exact configuration
// bytes (used to derive the revision); getenv resolves credential references.
// All problems are reported together.
func Compile(cfg *Config, raw []byte, getenv func(string) string) (*Snapshot, error) {
	var errs []error
	addf := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	switch cfg.Profile {
	case ProfileAirGapped, ProfileControlledEgress, ProfileOpenEgress:
	case "":
		addf("profile: required (air-gapped, controlled-egress or open-egress)")
	default:
		addf("profile: unknown value %q", cfg.Profile)
	}

	if cfg.Database.URLEnv != "" && getenv(cfg.Database.URLEnv) == "" {
		addf("database.url_env: environment variable %s is not set", cfg.Database.URLEnv)
	}
	poll, stale := cfg.Database.KeysPollEvery, cfg.Database.KeysMaxStaleness
	if poll < time.Second || poll > time.Hour {
		addf("database.keys_poll_every: must be between 1s and 1h (got %s)", poll)
	}
	if stale < poll || stale > 24*time.Hour {
		addf("database.keys_max_staleness: must be between keys_poll_every and 24h (got %s)", stale)
	}
	if cfg.Database.SpoolMaxBytes < 1<<20 {
		addf("database.spool_max_bytes: must be at least 1048576 (1 MiB)")
	}

	if cfg.Limits.MaxInflight < 1 {
		addf("limits.max_inflight: must be at least 1")
	}
	if cfg.Audit.SealEveryEvents < 1 {
		addf("audit.seal_every_events: must be at least 1")
	}
	if cfg.Audit.SealEvery < time.Second {
		addf("audit.seal_every: must be at least 1s")
	}
	if cfg.Audit.SigningKeyFile != "" && cfg.Database.URLEnv == "" {
		addf("audit.signing_key_file: the audit chain needs a database (database.url_env)")
	}
	for field, days := range map[string]*int{"usage_days": cfg.Outbox.Retention.UsageDays, "decision_days": cfg.Outbox.Retention.DecisionDays} {
		if days != nil && (*days < 0 || *days > MaxRetentionDays) {
			addf("outbox.retention.%s: must be between 0 and %d", field, MaxRetentionDays)
		}
	}
	if d := cfg.Outbox.Retention.DecisionDays; d != nil && *d > 0 && cfg.Audit.SigningKeyFile == "" {
		addf("outbox.retention.decision_days: decision records are only removed under a signed seal, set audit.signing_key_file")
	}
	if p := cfg.Outbox.PruneEvery; p < time.Minute || p > 24*time.Hour {
		addf("outbox.prune_every: must be between 1m and 24h")
	}
	if p := cfg.Workers.PollInterval; p < 10*time.Millisecond || p > time.Minute {
		addf("workers.poll_interval: must be between 10ms and 1m")
	}
	if n := cfg.Workers.BatchSize; n < 1 || n > 5000 {
		addf("workers.batch_size: must be between 1 and 5000")
	}
	if n := cfg.Quota.DefaultOutputTokens; n < 1 || n > MaxDefaultOutputTokens {
		addf("quota.default_output_tokens: must be between 1 and %d", MaxDefaultOutputTokens)
	}

	s := &Snapshot{
		Revision:    revisionOf(raw, cfg.PolicySources),
		LoadedAt:    time.Now().UTC(),
		Profile:     cfg.Profile,
		Limits:      cfg.Limits,
		Quota:       cfg.Quota,
		DocsEnabled: cfg.Docs.Enabled == nil || *cfg.Docs.Enabled,
		Backends:    map[string]*Backend{},
		Models:      map[string]*Model{},
		Keys:        map[string]*APIKey{},
		AdminTokens: map[string]*AdminToken{},
		Endpoints:   map[string]DestinationClass{},
	}

	if pe, err := policy.Compile(cfg.PolicySources); err != nil {
		addf("%v", err)
	} else {
		s.Policy, s.PolicySources = pe, cfg.PolicySources
	}

	if eng, err := inspect.New(cfg.Inspection, getenv); err != nil {
		addf("inspection: %v", err)
	} else {
		s.Inspector = eng
	}

	s.OIDC = cfg.OIDC
	if cfg.OIDC.Issuer != "" {
		compileOIDC(cfg, s, addf)
	} else if cfg.OIDC.Audience != "" || cfg.OIDC.JWKSURI != "" || len(cfg.OIDC.Mappings) > 0 {
		addf("oidc: issuer is required when any other oidc setting is present")
	}

	if v := cfg.Carbon.DefaultGPerKWh; v != nil && !validIntensity(*v) {
		addf("carbon.default_g_per_kwh: must be between 0 and %g", cost.MaxIntensity)
	}
	for region, v := range cfg.Carbon.Regions {
		if !idPattern.MatchString(region) {
			addf("carbon.regions: region %q must match %s", region, idPattern)
		}
		if !validIntensity(v) {
			addf("carbon.regions.%s: must be between 0 and %g", region, cost.MaxIntensity)
		}
	}

	for i := range cfg.Backends {
		b := cfg.Backends[i]
		where := fmt.Sprintf("backends[%d]", i)
		if !idPattern.MatchString(b.ID) {
			addf("%s: id %q must match %s", where, b.ID, idPattern)
			continue
		}
		where = fmt.Sprintf("backend %q", b.ID)
		if _, dup := s.Backends[b.ID]; dup {
			addf("%s: duplicate id", where)
			continue
		}
		if b.Type != "openai" {
			addf("%s: unsupported type %q (supported: openai)", where, b.Type)
		}
		switch b.DestinationClass {
		case ClassInternal, ClassApprovedExternal, ClassPublicExternal:
			if !cfg.Profile.allows(b.DestinationClass) && cfg.Profile != "" {
				addf("%s: destination_class %q is not allowed by profile %q", where, b.DestinationClass, cfg.Profile)
			}
		default:
			addf("%s: destination_class must be internal, approved-external or public-external (got %q)", where, b.DestinationClass)
		}
		if b.MaxClassification == "" {
			b.MaxClassification = defaultMaxClassification(b.DestinationClass)
		} else if b.MaxClassification.Rank() < 0 {
			addf("%s: unknown max_classification %q", where, b.MaxClassification)
		}

		u, err := url.Parse(b.BaseURL)
		switch {
		case err != nil || u.Host == "":
			addf("%s: base_url %q is not a valid absolute URL", where, b.BaseURL)
		case u.Scheme != "http" && u.Scheme != "https":
			addf("%s: base_url scheme must be http or https", where)
		case u.User != nil || u.RawQuery != "" || u.Fragment != "":
			addf("%s: base_url must not contain credentials, query or fragment", where)
		default:
			b.URL = u
			key := EndpointKey(u)
			if prev, ok := s.Endpoints[key]; ok && prev != b.DestinationClass {
				addf("%s: endpoint %s is already declared with class %q", where, key, prev)
			}
			s.Endpoints[key] = b.DestinationClass
		}

		if b.Region != "" && !idPattern.MatchString(b.Region) {
			addf("%s: region %q must match %s", where, b.Region, idPattern)
		}
		if v, ok := cfg.Carbon.Regions[b.Region]; b.Region != "" && ok {
			b.CarbonGPerKWh = &v
		} else if cfg.Carbon.DefaultGPerKWh != nil {
			b.CarbonGPerKWh = cfg.Carbon.DefaultGPerKWh
		}

		if b.APIKeyEnv != "" {
			if b.Credential = getenv(b.APIKeyEnv); b.Credential == "" {
				addf("%s: environment variable %s (api_key_env) is empty or unset", where, b.APIKeyEnv)
			}
		}
		s.Backends[b.ID] = &b
	}

	for i := range cfg.Models {
		m := cfg.Models[i]
		if m.Name == "" {
			addf("models[%d]: name required", i)
			continue
		}
		where := fmt.Sprintf("model %q", m.Name)
		if _, dup := s.Models[m.Name]; dup {
			addf("%s: duplicate name", where)
			continue
		}
		if m.Type != "chat" {
			addf("%s: unsupported type %q (supported: chat)", where, m.Type)
		}
		if len(m.Route) == 0 {
			addf("%s: route must list at least one backend", where)
		}
		route := make([]Target, len(m.Route))
		for j, t := range m.Route {
			if _, ok := s.Backends[t.Backend]; !ok {
				addf("%s: route[%d] references unknown backend %q", where, j, t.Backend)
			}
			if t.UpstreamModel == "" {
				t.UpstreamModel = m.Name
			}
			if t.Price != nil {
				if err := t.Price.Validate(); err != nil {
					addf("%s: route[%d]: %v", where, j, err)
				}
			}
			if t.Energy != nil {
				if err := t.Energy.Validate(); err != nil {
					addf("%s: route[%d]: %v", where, j, err)
				}
			}
			route[j] = t
		}
		m.Route = route
		s.Models[m.Name] = &m
		s.ModelNames = append(s.ModelNames, m.Name)
	}
	sort.Strings(s.ModelNames)

	if s.Policy != nil && len(s.Policy.Scopes(quota.BudgetEUR)) > 0 {
		for _, name := range s.ModelNames {
			for j, t := range s.Models[name].Route {
				if t.Price == nil {
					s.Warnings = append(s.Warnings, fmt.Sprintf("model %q route[%d] (backend %q) has no price: what it serves does not use the budget_eur quotas", name, j, t.Backend))
				}
			}
		}
	}

	for i := range cfg.APIKeys {
		k := cfg.APIKeys[i]
		where := fmt.Sprintf("api_keys[%d]", i)
		if !idPattern.MatchString(k.ID) {
			addf("%s: id %q must match %s", where, k.ID, idPattern)
			continue
		}
		where = fmt.Sprintf("api key %q", k.ID)
		h, ok := strings.CutPrefix(strings.ToLower(k.Hash), "sha256:")
		if !ok || len(h) != 64 {
			addf("%s: hash must be \"sha256:\" followed by 64 hex characters (use `tavian keygen`)", where)
			continue
		}
		if _, err := hex.DecodeString(h); err != nil {
			addf("%s: hash is not valid hex", where)
			continue
		}
		if _, dup := s.Keys[h]; dup {
			addf("%s: duplicate hash", where)
			continue
		}
		if len(k.AllowedModels) == 0 {
			addf("%s: allowed_models must list at least one pattern (an empty list would allow nothing)", where)
		}
		if k.MaxClassification.Rank() < 0 {
			addf("%s: unknown max_classification %q", where, k.MaxClassification)
		}
		s.Keys[h] = &k
	}

	adminIDs := map[string]bool{}
	adminErrs := len(errs)
	for i := range cfg.Admin.Tokens {
		t := cfg.Admin.Tokens[i]
		where := fmt.Sprintf("admin.tokens[%d]", i)
		if !idPattern.MatchString(t.ID) {
			addf("%s: id %q must match %s", where, t.ID, idPattern)
			continue
		}
		where = fmt.Sprintf("admin token %q", t.ID)
		if adminIDs[t.ID] {
			addf("%s: duplicate id", where)
			continue
		}
		adminIDs[t.ID] = true
		if !t.Role.Valid() {
			addf("%s: role must be admin, operator or auditor (got %q)", where, t.Role)
			continue
		}
		h, ok := strings.CutPrefix(strings.ToLower(t.Hash), "sha256:")
		if !ok || len(h) != 64 {
			addf("%s: hash must be \"sha256:\" followed by 64 hex characters (use `tavian keygen -admin`)", where)
			continue
		}
		if _, err := hex.DecodeString(h); err != nil {
			addf("%s: hash is not valid hex", where)
			continue
		}
		if _, dup := s.AdminTokens[h]; dup {
			addf("%s: duplicate hash", where)
			continue
		}
		s.AdminTokens[h] = &t
	}
	if f := cfg.Admin.UseFlushEvery; f < time.Second || f > time.Hour {
		addf("admin.use_flush_every: must be between 1s and 1h (got %s)", f)
	}
	if len(cfg.Admin.Tokens) > 0 && !s.HasAdmin() && len(errs) == adminErrs {
		addf("admin.tokens: at least one token needs the role admin, or nobody could change the configuration")
	}
	if len(cfg.Admin.Tokens) > 0 && cfg.Database.URLEnv == "" {
		addf("admin.tokens: the administration API records every change in the database (database.url_env)")
	}

	if len(errs) > 0 {
		return nil, fmt.Errorf("invalid configuration:\n%w", errors.Join(errs...))
	}
	return s, nil
}

// HasAdmin says whether a token with the role admin is configured.
func (s *Snapshot) HasAdmin() bool {
	for _, t := range s.AdminTokens {
		if t.Role == RoleAdmin {
			return true
		}
	}
	return false
}

// KeyExpiry summarises which API keys, or admin tokens, have expired or are
// about to.
type KeyExpiry struct {
	// Expired and Soon hold ids, sorted.
	Expired, Soon []string
	// Next is the time until the nearest expiry among those not yet expired;
	// HasNext is false when none exists.
	Next    time.Duration
	HasNext bool
}

// KeyExpiries reports expired keys, keys expiring within soonWithin, and the
// nearest upcoming expiry, as of now.
func (s *Snapshot) KeyExpiries(now time.Time, soonWithin time.Duration) KeyExpiry {
	var e []expiring
	for _, k := range s.Keys {
		e = append(e, expiring{k.ID, k.ExpiresAt})
	}
	return summarise(e, now, soonWithin)
}

// AdminTokenExpiries is KeyExpiries for the tokens of the administration API.
func (s *Snapshot) AdminTokenExpiries(now time.Time, soonWithin time.Duration) KeyExpiry {
	var e []expiring
	for _, t := range s.AdminTokens {
		e = append(e, expiring{t.ID, t.ExpiresAt})
	}
	return summarise(e, now, soonWithin)
}

// HasLiveAdmin says whether a token with the role admin is configured that has
// not expired at now.
func (s *Snapshot) HasLiveAdmin(now time.Time) bool {
	for _, t := range s.AdminTokens {
		if t.Role == RoleAdmin && !t.Expired(now) {
			return true
		}
	}
	return false
}

type expiring struct {
	id string
	at time.Time
}

func summarise(items []expiring, now time.Time, soonWithin time.Duration) KeyExpiry {
	var out KeyExpiry
	for _, it := range items {
		if it.at.IsZero() {
			continue
		}
		left := it.at.Sub(now)
		if left <= 0 {
			out.Expired = append(out.Expired, it.id)
			continue
		}
		if left <= soonWithin {
			out.Soon = append(out.Soon, it.id)
		}
		if !out.HasNext || left < out.Next {
			out.Next, out.HasNext = left, true
		}
	}
	sort.Strings(out.Expired)
	sort.Strings(out.Soon)
	return out
}

// Holder publishes the current Snapshot to the data plane. Swaps are atomic;
// readers always see a complete, validated snapshot.
type Holder struct{ p atomic.Pointer[Snapshot] }

// Load returns the current snapshot, or nil if none has been stored.
func (h *Holder) Load() *Snapshot { return h.p.Load() }

// Store publishes s.
func (h *Holder) Store(s *Snapshot) { h.p.Store(s) }

// revisionOf identifies a configuration: the hash of the configuration file
// and, when there are any, of the policy files by name. Without policy files it
// is the hash of the file alone, as before they existed.
func revisionOf(raw []byte, policies []policy.Source) string {
	h := sha256.New()
	h.Write(raw)
	if len(policies) > 0 {
		sorted := append([]policy.Source(nil), policies...)
		sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
		for _, p := range sorted {
			h.Write([]byte{0})
			h.Write([]byte(p.Name))
			h.Write([]byte{0})
			h.Write(p.Raw)
		}
	}
	return hex.EncodeToString(h.Sum(nil))[:12]
}
