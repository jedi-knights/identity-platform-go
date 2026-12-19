package portalauth

import (
	"context"
	"fmt"
	"net/http"
)

// tokenProvider is the minimum surface Transport needs from a token
// source. Keeping the dependency as an interface (rather than
// *TokenSource directly) lets tests inject a fake without a working
// /oauth/token endpoint.
type tokenProvider interface {
	Token(ctx context.Context) (string, error)
}

// Transport wraps a base http.RoundTripper and attaches an
// `Authorization: Bearer <token>` header to every outbound request.
// The token comes from the configured source — typically a
// *TokenSource whose cache the composition root warms at startup.
//
// Transport does not retry on 401. A rejected token is almost
// always an auth-configuration drift (wrong audience, revoked
// client, expired JWKS cache on the backend), and retrying with
// the same cached token converges to the same 401. The caller sees
// the 401 and surfaces it through the aggregator's per-bundle Result
// map, which is the right place for an operator to notice.
type Transport struct {
	// Source mints the token attached on each call. Required.
	Source tokenProvider
	// Base is the inner RoundTripper. Nil = http.DefaultTransport.
	Base http.RoundTripper
}

// RoundTrip satisfies http.RoundTripper. The request is cloned
// before mutation so the caller's *http.Request stays
// unobservable-side-effect-free, per the http.RoundTripper contract.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	tok, err := t.Source.Token(req.Context())
	if err != nil {
		return nil, fmt.Errorf("portalauth: mint token: %w", err)
	}
	cloned := req.Clone(req.Context())
	cloned.Header.Set("Authorization", "Bearer "+tok)
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(cloned)
}

// WrapClient returns a copy of base with Transport replaced by one
// that mints + attaches tokens from source. The base client's Timeout
// and other fields are preserved. Composition-root sugar: one call
// to swap the fan-out client's transport in-place.
func WrapClient(base *http.Client, source *TokenSource) *http.Client {
	wrapped := *base
	wrapped.Transport = &Transport{Source: source, Base: base.Transport}
	return &wrapped
}
