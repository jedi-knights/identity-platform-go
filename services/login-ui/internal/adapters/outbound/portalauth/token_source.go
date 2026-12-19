// Package portalauth mints the OAuth 2.0 client_credentials token
// login-ui presents to cutline and holocron on every /internal/provision
// and /internal/subscription_event call (ADR-0033 §5; closes the gap
// filed as identity-platform-go issue #318).
//
// Shape: one TokenSource per service instance, lazily fetches a bearer
// token via POST /oauth/token on auth-server, caches it until near-
// expiry, refreshes on-demand under a mutex so concurrent callers share
// one refresh. The Transport wraps a base http.RoundTripper and attaches
// `Authorization: Bearer <token>` to every outbound request.
//
// Scope and audience are configuration — login-ui uses scope
// `portal:provision` (matching cutline + holocron `portalauth.
// RequiredScope`) and an operator-settable audience that both backends
// must verify against. Per RFC 8707, the audience is threaded as the
// `resource` form field so auth-server's RS256TokenGenerator (see
// services/auth-server/internal/application/rs256_token.go:58-62) bakes
// it into the issued token's `aud` claim.
//
// The package intentionally avoids golang.org/x/oauth2: one-caller
// surface, a few dozen lines of HTTP + mutex-guarded cache, no refresh-
// token or redirect-URL logic required. If a second service needs the
// same pattern, promote to go-platform rather than reach for oauth2.
package portalauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// DefaultRefreshLeeway is the slack the token source leaves before a
// cached token's expiry. Matches auth-server's typical 3600s access-
// token TTL — a 30-second leeway keeps the token fresh across typical
// request bursts without churning on every call.
const DefaultRefreshLeeway = 30 * time.Second

// TokenSource caches a client_credentials access token and refreshes
// it on-demand. Safe for concurrent use.
type TokenSource struct {
	tokenURL     string
	clientID     string
	clientSecret string
	scope        string
	audience     string
	httpClient   *http.Client
	leeway       time.Duration
	now          func() time.Time

	mu      sync.Mutex
	token   string
	expires time.Time
}

// Config carries the TokenSource's dependencies. Every string field is
// required; HTTPClient defaults to http.DefaultClient when nil (callers
// typically pass a client with a short timeout + the fleet otelhttp
// transport). Leeway defaults to DefaultRefreshLeeway.
type Config struct {
	TokenURL     string
	ClientID     string
	ClientSecret string
	Scope        string
	Audience     string
	HTTPClient   *http.Client
	Leeway       time.Duration
	// Now returns the current wall-clock time. Nil = time.Now.
	// Overridable so the test fake can advance time deterministically.
	Now func() time.Time
}

// New returns a configured TokenSource. All string fields must be
// non-empty — a mis-composed container fails here rather than at the
// first fan-out call. Audience must match the backends' configured
// expected-audience value exactly (one shared audience is simpler than
// per-backend; split only when a security boundary demands it).
func New(cfg Config) (*TokenSource, error) {
	if err := validateConfig(cfg); err != nil {
		return nil, err
	}
	cfg = applyConfigDefaults(cfg)
	return &TokenSource{
		tokenURL:     cfg.TokenURL,
		clientID:     cfg.ClientID,
		clientSecret: cfg.ClientSecret,
		scope:        cfg.Scope,
		audience:     cfg.Audience,
		httpClient:   cfg.HTTPClient,
		leeway:       cfg.Leeway,
		now:          cfg.Now,
	}, nil
}

// validateConfig enforces the required-string invariants New promises.
// Split from New so each helper stays flat on gocyclo.
func validateConfig(cfg Config) error {
	if cfg.TokenURL == "" {
		return errors.New("portalauth: TokenURL is required")
	}
	if cfg.ClientID == "" {
		return errors.New("portalauth: ClientID is required")
	}
	if cfg.ClientSecret == "" {
		return errors.New("portalauth: ClientSecret is required")
	}
	if cfg.Scope == "" {
		return errors.New("portalauth: Scope is required")
	}
	if cfg.Audience == "" {
		return errors.New("portalauth: Audience is required")
	}
	return nil
}

// applyConfigDefaults substitutes safe defaults for the three optional
// fields. Returns the filled-in Config so New's struct literal stays
// one block.
func applyConfigDefaults(cfg Config) Config {
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = http.DefaultClient
	}
	if cfg.Leeway <= 0 {
		cfg.Leeway = DefaultRefreshLeeway
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return cfg
}

// Token returns a valid bearer token, refreshing when the cached one
// is within Leeway of expiry. Concurrent callers share one refresh
// under the mutex — the second caller sees the freshly-cached value
// rather than racing a parallel fetch.
func (ts *TokenSource) Token(ctx context.Context) (string, error) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if ts.token != "" && ts.now().Add(ts.leeway).Before(ts.expires) {
		return ts.token, nil
	}
	tok, ttl, err := ts.fetch(ctx)
	if err != nil {
		return "", err
	}
	ts.token = tok
	ts.expires = ts.now().Add(ttl)
	return ts.token, nil
}

// tokenResponse mirrors the subset of RFC 6749 §5.1 fields auth-server
// returns on a successful client_credentials grant. ExpiresIn is
// seconds-until-expiry; a value of zero (field omitted) is treated as
// "no caching possible, refresh on every call" by setting the cached
// expiry to now, which forces the next call through fetch.
type tokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int64  `json:"expires_in"`
}

// fetch performs the POST /oauth/token exchange. Requires HTTP Basic
// auth on client_id/client_secret (RFC 6749 §2.3.1 — form-body
// credentials are permitted but Basic is the interop default).
func (ts *TokenSource) fetch(ctx context.Context) (string, time.Duration, error) {
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("scope", ts.scope)
	form.Set("resource", ts.audience)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ts.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, fmt.Errorf("portalauth: build token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.SetBasicAuth(ts.clientID, ts.clientSecret)
	resp, err := ts.httpClient.Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("portalauth: token request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return "", 0, fmt.Errorf("portalauth: token endpoint returned %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	var tr tokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tr); err != nil {
		return "", 0, fmt.Errorf("portalauth: decode token response: %w", err)
	}
	if tr.AccessToken == "" {
		return "", 0, errors.New("portalauth: token endpoint returned empty access_token")
	}
	ttl := time.Duration(tr.ExpiresIn) * time.Second
	return tr.AccessToken, ttl, nil
}
