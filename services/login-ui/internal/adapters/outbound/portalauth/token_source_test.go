package portalauth_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/adapters/outbound/portalauth"
)

// fakeClock drives TokenSource.now deterministically so tests can
// move past the near-expiry leeway without a real sleep.
type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

// serveToken returns a /oauth/token stub that hands out sequential
// access tokens with the given TTL. calls tracks fetch count so tests
// can assert cache behavior.
func serveToken(t *testing.T, ttlSeconds int64, calls *atomic.Int32) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assertTokenRequestShape(t, r)
		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"access_token":"tok-%d","token_type":"Bearer","expires_in":%d}`, n, ttlSeconds)
	}))
}

// assertTokenRequestShape pins the client_credentials wire contract
// serveToken guards. Split into header/auth/form helpers so each stays
// flat on gocyclo.
func assertTokenRequestShape(t *testing.T, r *http.Request) {
	t.Helper()
	assertTokenRequestHeaders(t, r)
	assertTokenRequestAuth(t, r)
	assertTokenRequestForm(t, r)
}

func assertTokenRequestHeaders(t *testing.T, r *http.Request) {
	t.Helper()
	if r.Method != http.MethodPost {
		t.Errorf("method = %s, want POST", r.Method)
	}
	if ct := r.Header.Get("Content-Type"); ct != "application/x-www-form-urlencoded" {
		t.Errorf("content-type = %q, want form", ct)
	}
}

func assertTokenRequestAuth(t *testing.T, r *http.Request) {
	t.Helper()
	user, pass, ok := r.BasicAuth()
	if !ok || user == "" || pass == "" {
		t.Errorf("basic auth missing: user=%q pass_len=%d ok=%v", user, len(pass), ok)
	}
}

func assertTokenRequestForm(t *testing.T, r *http.Request) {
	t.Helper()
	if err := r.ParseForm(); err != nil {
		t.Fatalf("parse form: %v", err)
	}
	if got := r.Form.Get("grant_type"); got != "client_credentials" {
		t.Errorf("grant_type = %q, want client_credentials", got)
	}
	if got := r.Form.Get("resource"); got == "" {
		t.Error("resource (audience) must be forwarded as a form field")
	}
}

func baseConfig(tokenURL string, clock *fakeClock) portalauth.Config {
	return portalauth.Config{
		TokenURL:     tokenURL,
		ClientID:     "login-ui-portal",
		ClientSecret: "test-secret",
		Scope:        "portal:provision",
		Audience:     "jedi-knights-portal",
		HTTPClient:   &http.Client{Timeout: 2 * time.Second},
		Leeway:       30 * time.Second,
		Now:          clock.now,
	}
}

func TestToken_CachesWithinLeeway(t *testing.T) {
	calls := &atomic.Int32{}
	srv := serveToken(t, 300, calls)
	defer srv.Close()
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	ts, err := portalauth.New(baseConfig(srv.URL, clock))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	first, err := ts.Token(context.Background())
	if err != nil {
		t.Fatalf("first Token: %v", err)
	}
	// Advance less than TTL − Leeway: cache hit.
	clock.t = clock.t.Add(200 * time.Second)
	second, err := ts.Token(context.Background())
	if err != nil {
		t.Fatalf("second Token: %v", err)
	}
	if first != second {
		t.Errorf("cached token changed: %q != %q", first, second)
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("fetch calls = %d, want 1 (cache hit)", got)
	}
}

func TestToken_RefreshesPastLeeway(t *testing.T) {
	calls := &atomic.Int32{}
	srv := serveToken(t, 60, calls)
	defer srv.Close()
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	ts, err := portalauth.New(baseConfig(srv.URL, clock))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	first, err := ts.Token(context.Background())
	if err != nil {
		t.Fatalf("first Token: %v", err)
	}
	// Advance into the leeway window: expired for caching purposes.
	clock.t = clock.t.Add(40 * time.Second)
	second, err := ts.Token(context.Background())
	if err != nil {
		t.Fatalf("second Token: %v", err)
	}
	if first == second {
		t.Error("token did not refresh past leeway")
	}
	if got := calls.Load(); got != 2 {
		t.Errorf("fetch calls = %d, want 2 (refresh)", got)
	}
}

func TestToken_PropagatesServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
	}))
	defer srv.Close()
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	ts, err := portalauth.New(baseConfig(srv.URL, clock))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := ts.Token(context.Background()); err == nil {
		t.Fatal("expected error on 401 from token endpoint")
	}
}

func TestNew_RequiresAllFields(t *testing.T) {
	full := portalauth.Config{
		TokenURL:     "https://auth/token",
		ClientID:     "c",
		ClientSecret: "s",
		Scope:        "portal:provision",
		Audience:     "a",
	}
	cases := []struct {
		name string
		mut  func(*portalauth.Config)
	}{
		{"empty TokenURL", func(c *portalauth.Config) { c.TokenURL = "" }},
		{"empty ClientID", func(c *portalauth.Config) { c.ClientID = "" }},
		{"empty ClientSecret", func(c *portalauth.Config) { c.ClientSecret = "" }},
		{"empty Scope", func(c *portalauth.Config) { c.Scope = "" }},
		{"empty Audience", func(c *portalauth.Config) { c.Audience = "" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := full
			tc.mut(&cfg)
			if _, err := portalauth.New(cfg); err == nil {
				t.Fatal("expected error for missing field")
			}
		})
	}
}
