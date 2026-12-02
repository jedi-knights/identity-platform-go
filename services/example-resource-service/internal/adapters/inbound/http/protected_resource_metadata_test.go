//go:build unit

// Black-box tests for RFC 9728 protected resource metadata (ADR-0031),
// driven through NewRouter — the real public surface. Route registration,
// the document, and the WWW-Authenticate parameter are all observable from
// there, so none of this needs to reach into the package.
package http_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jedi-knights/go-platform/apperrors"
	"github.com/jedi-knights/go-platform/jwtutil"
	"github.com/jedi-knights/go-platform/testutil"

	resourcehttp "github.com/ocrosby/identity-platform-go/services/example-resource-service/internal/adapters/inbound/http"
	"github.com/ocrosby/identity-platform-go/services/example-resource-service/internal/application"
	"github.com/ocrosby/identity-platform-go/services/example-resource-service/internal/domain"
	"github.com/ocrosby/identity-platform-go/services/example-resource-service/internal/ports"
)

const (
	testSigningKey = "test-signing-key-at-least-32-characters-long"
	testResource   = "https://api.example.com"
	testIssuer     = "https://auth.example.com"
)

// --- fakes ---

type stubResourceService struct{}

func (stubResourceService) ListResources(context.Context) ([]*domain.Resource, error) {
	return []*domain.Resource{{ID: "r1", Name: "Resource One"}}, nil
}

func (stubResourceService) GetResource(_ context.Context, id string) (*domain.Resource, error) {
	return nil, apperrors.New(apperrors.ErrCodeNotFound, "resource "+id+" not found")
}

func (stubResourceService) CreateResource(context.Context, domain.CreateResourceRequest) (*domain.Resource, error) {
	return &domain.Resource{ID: "r2", Name: "Resource Two"}, nil
}

// stubIntrospector returns a fixed result, standing in for
// token-introspection-service. It is the only path that can report a cnf.jkt,
// so it is the only way to reach the RFC 9449 DPoP challenge.
type stubIntrospector struct {
	result *ports.IntrospectionResult
}

func (s stubIntrospector) Introspect(context.Context, string) (*ports.IntrospectionResult, error) {
	return s.result, nil
}

// --- helpers ---

// newTestRouter builds the real router in HS256 standalone mode. resource is
// the configured resource identifier; passing "" selects the pre-ADR-0031
// fallback where no metadata document is derivable.
func newTestRouter(t *testing.T, resource string) http.Handler {
	t.Helper()
	logger := testutil.NewTestLogger()
	svc := stubResourceService{}
	handler := resourcehttp.NewHandler(svc, svc, svc, logger, nil)

	var metadata *application.ProtectedResourceMetadataProvider
	if resource != "" {
		var err error
		metadata, err = application.NewProtectedResourceMetadataProvider(
			application.ProtectedResourceMetadataConfig{
				Resource:            resource,
				AuthorizationServer: testIssuer,
				ScopesSupported:     resourcehttp.ProtectedResourceScopes(),
				ResourceName:        "example-resource-service",
			})
		if err != nil {
			t.Fatalf("constructing metadata provider: %v", err)
		}
	}

	cfg := resourcehttp.RouterConfig{
		Handler:    handler,
		Logger:     logger,
		SigningKey: []byte(testSigningKey),
		Audience:   resource,
		Issuer:     testIssuer,
	}
	// A nil interface must stay nil — assigning a typed nil pointer would
	// make the interface non-nil and defeat the fallback branch entirely.
	if metadata != nil {
		cfg.Metadata = metadata
	}
	return resourcehttp.NewRouter(cfg)
}

// tokenWithScope signs an HS256 token this router accepts, carrying scope.
func tokenWithScope(t *testing.T, scope string) string {
	t.Helper()
	raw, err := jwtutil.Sign(jwtutil.NewClaims(jwtutil.ClaimsConfig{
		Issuer:    testIssuer,
		Subject:   "user-1",
		Audience:  []string{testResource},
		Scope:     scope,
		IssuedAt:  time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
	}), []byte(testSigningKey))
	if err != nil {
		t.Fatalf("signing test token: %v", err)
	}
	return raw
}

func get(t *testing.T, router http.Handler, path string, header map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, path, nil)
	for k, v := range header {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r)
	return w
}

// --- the document ---

// The document exists to tell a client that has no token how to get one, so
// an authenticated well-known route would be self-defeating.
func TestWellKnown_ServedWithoutAuthentication(t *testing.T) {
	t.Parallel()

	// Arrange
	router := newTestRouter(t, testResource)

	// Act
	w := get(t, router, domain.WellKnownSegment, nil)

	// Assert
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", w.Code, w.Body.String())
	}
	assertCacheableJSON(t, w)
	doc := decodeDocument(t, w)
	if doc.Resource != testResource {
		t.Errorf("resource = %q, want %q", doc.Resource, testResource)
	}
	if !slices.Equal(doc.AuthorizationServers, []string{testIssuer}) {
		t.Errorf("authorization_servers = %q, want [%q]", doc.AuthorizationServers, testIssuer)
	}
}

// assertCacheableJSON checks the two response headers ADR-0031 specifies for
// the document: JSON content type and a one-hour public cache, matching
// ADR-0012's choice for authorization-server metadata.
func assertCacheableJSON(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	if cc := w.Header().Get("Cache-Control"); cc != "public, max-age=3600" {
		t.Errorf("Cache-Control = %q, want public, max-age=3600", cc)
	}
}

func decodeDocument(t *testing.T, w *httptest.ResponseRecorder) domain.ProtectedResourceMetadata {
	t.Helper()
	var doc domain.ProtectedResourceMetadata
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
		t.Fatalf("decoding document: %v", err)
	}
	return doc
}

// RFC 9728 §3.1 path insertion, asserted through the router: the document for
// a resource with a path lives at /.well-known/oauth-protected-resource/v1,
// and the unsuffixed path describes a *different* resource, so it must 404
// rather than serve this one's document.
func TestWellKnown_PathInsertionForResourceWithPath(t *testing.T) {
	t.Parallel()

	// Arrange
	router := newTestRouter(t, "https://api.example.com/v1")

	// Act
	served := get(t, router, domain.WellKnownSegment+"/v1", nil)
	wrong := get(t, router, domain.WellKnownSegment, nil)
	suffixed := get(t, router, "/v1"+domain.WellKnownSegment, nil)

	// Assert
	if served.Code != http.StatusOK {
		t.Fatalf("GET %s/v1 = %d, want 200; body = %s",
			domain.WellKnownSegment, served.Code, served.Body.String())
	}
	if wrong.Code != http.StatusNotFound {
		t.Errorf("GET %s = %d, want 404 — that path names a different resource",
			domain.WellKnownSegment, wrong.Code)
	}
	// The intuitive-but-wrong shape must not work, or an implementation that
	// suffixes instead of inserting would appear to interoperate.
	if suffixed.Code == http.StatusOK {
		t.Errorf("GET /v1%s = 200, want a non-2xx — RFC 9728 §3.1 inserts the "+
			"well-known segment, it does not suffix it", domain.WellKnownSegment)
	}
}

// --- the challenge parameter (RFC 9728 §5.1) ---

// The 401 is the only thing an unregistered client is guaranteed to see, so
// every challenge carries the pointer — not just the invalid_token ones.
// insufficient_scope is the case where it matters most, since scopes_supported
// is what tells the client which scope to ask for next.
func TestChallenges_CarryResourceMetadata(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		path string
		// auth is the Authorization header value; "" sends none.
		// "scope:<v>" signs a valid token carrying scope <v>.
		auth      string
		wantError string
	}{
		{
			name: "missing authorization header",
			path: "/resources",
		},
		{
			name:      "malformed token",
			path:      "/resources",
			auth:      "Bearer not-a-jwt",
			wantError: `error="invalid_token"`,
		},
		{
			name:      "insufficient scope",
			path:      "/resources",
			auth:      "scope:unrelated",
			wantError: `error="insufficient_scope"`,
		},
		{
			name:      "insufficient user authentication",
			path:      "/resources/sensitive",
			auth:      "scope:read",
			wantError: `error="insufficient_user_authentication"`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange
			router := newTestRouter(t, testResource)
			header := authHeader(t, tc.auth)

			// Act
			w := get(t, router, tc.path, header)

			// Assert
			assertChallenged(t, w, tc.wantError)
		})
	}
}

// authHeader turns a case's auth spec into request headers. "scope:<v>" signs
// a token this router accepts carrying scope <v>; "" sends no header.
func authHeader(t *testing.T, spec string) map[string]string {
	t.Helper()
	switch {
	case spec == "":
		return nil
	case strings.HasPrefix(spec, "scope:"):
		return map[string]string{
			"Authorization": "Bearer " + tokenWithScope(t, strings.TrimPrefix(spec, "scope:")),
		}
	default:
		return map[string]string{"Authorization": spec}
	}
}

// assertChallenged checks the response is a challenge carrying this
// resource's metadata pointer, the expected error code, and the realm the
// service used before ADR-0031.
func assertChallenged(t *testing.T, w *httptest.ResponseRecorder, wantError string) {
	t.Helper()
	if w.Code != http.StatusUnauthorized && w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 401 or 403; body = %s", w.Code, w.Body.String())
	}
	got := w.Header().Get("WWW-Authenticate")
	want := `resource_metadata="` + testResource + domain.WellKnownSegment + `"`
	if !strings.Contains(got, want) {
		t.Errorf("WWW-Authenticate = %q, want it to contain %s", got, want)
	}
	if wantError != "" && !strings.Contains(got, wantError) {
		t.Errorf("WWW-Authenticate = %q, want it to contain %s", got, wantError)
	}
	if !strings.Contains(got, `realm="example-resource-service"`) {
		t.Errorf("WWW-Authenticate = %q, want the existing realm preserved", got)
	}
}

// With no resource identifier configured there is no document to point at,
// and the headers must stay exactly as they were before ADR-0031 — a dangling
// resource_metadata would send a client to a 404.
func TestChallenges_OmitResourceMetadataWhenNoResourceConfigured(t *testing.T) {
	t.Parallel()

	// Arrange
	router := newTestRouter(t, "")

	// Act
	w := get(t, router, "/resources", nil)

	// Assert
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", w.Code)
	}
	got := w.Header().Get("WWW-Authenticate")
	if strings.Contains(got, "resource_metadata") {
		t.Errorf("WWW-Authenticate = %q, want no resource_metadata parameter", got)
	}
	if got != `Bearer realm="example-resource-service"` {
		t.Errorf("WWW-Authenticate = %q, want the pre-ADR-0031 header unchanged", got)
	}
}

// With no document configured the route must not exist at all, rather than
// serve an empty or half-built document.
func TestWellKnown_NotRegisteredWhenNoResourceConfigured(t *testing.T) {
	t.Parallel()

	// Arrange
	router := newTestRouter(t, "")

	// Act
	w := get(t, router, domain.WellKnownSegment, nil)

	// Assert
	if w.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", w.Code)
	}
}

// --- scopes derived from the routing table ---

// ADR-0031 requires scopes_supported to come from the router's own wiring, so
// that adding a route with a new scope cannot silently omit it from the
// document. This is the derivation, not a hand-maintained list.
func TestProtectedResourceScopes_MatchesWhatTheRouterEnforces(t *testing.T) {
	t.Parallel()

	// Arrange / Act
	got := resourcehttp.ProtectedResourceScopes()

	// Assert
	want := []string{"read", "write"}
	if len(got) != len(want) {
		t.Fatalf("ProtectedResourceScopes() = %q, want %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("ProtectedResourceScopes() = %q, want %q", got, want)
		}
	}

	// Every advertised scope must actually gate a route: a token carrying
	// only that scope reaches a handler rather than being rejected.
	router := newTestRouter(t, testResource)
	w := get(t, router, "/resources", map[string]string{
		"Authorization": "Bearer " + tokenWithScope(t, "read"),
	})
	if w.Code != http.StatusOK {
		t.Errorf("GET /resources with the advertised read scope = %d, want 200; body = %s",
			w.Code, w.Body.String())
	}
}

// RFC 9449 §7.1 uses the DPoP scheme, not Bearer, when the failure is about
// the proof — that is how a client knows to retry with a proof rather than
// with a different token. The resource_metadata parameter still belongs on it:
// a client that cannot produce a proof needs the document as much as one with
// no token at all.
func TestDPoPChallenge_KeepsItsSchemeAndCarriesResourceMetadata(t *testing.T) {
	t.Parallel()

	// Arrange — a DPoP-bound token presented with no DPoP header.
	logger := testutil.NewTestLogger()
	svc := stubResourceService{}
	metadata, err := application.NewProtectedResourceMetadataProvider(
		application.ProtectedResourceMetadataConfig{
			Resource:        testResource,
			ScopesSupported: resourcehttp.ProtectedResourceScopes(),
		})
	if err != nil {
		t.Fatalf("constructing metadata provider: %v", err)
	}
	router := resourcehttp.NewRouter(resourcehttp.RouterConfig{
		Handler: resourcehttp.NewHandler(svc, svc, svc, logger, nil),
		Logger:  logger,
		Introspector: stubIntrospector{result: &ports.IntrospectionResult{
			Active:   true,
			Subject:  "user-1",
			Scope:    "read",
			Audience: []string{testResource},
			CNFJKT:   "a-thumbprint",
		}},
		Audience: testResource,
		Metadata: metadata,
	})

	// Act
	w := get(t, router, "/resources/dpop-protected", map[string]string{
		"Authorization": "Bearer any-token",
	})

	// Assert
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401; body = %s", w.Code, w.Body.String())
	}
	got := w.Header().Get("WWW-Authenticate")
	if !strings.HasPrefix(got, `DPoP algs="ES256 RS256"`) {
		t.Errorf("WWW-Authenticate = %q, want the DPoP scheme with its algs first", got)
	}
	if strings.Contains(got, "realm=") {
		t.Errorf("WWW-Authenticate = %q, want no realm on a DPoP challenge", got)
	}
	if want := `resource_metadata="` + testResource + domain.WellKnownSegment + `"`; !strings.Contains(got, want) {
		t.Errorf("WWW-Authenticate = %q, want it to contain %s", got, want)
	}
}

// A DPoP-bound token that does present a matching proof is not this ADR's
// concern, but the no-op path for an *unbound* token must keep working — the
// challenge refactor touched the same function.
func TestDPoPMiddleware_StillPassesThroughUnboundTokens(t *testing.T) {
	t.Parallel()

	// Arrange
	logger := testutil.NewTestLogger()
	svc := stubResourceService{}
	router := resourcehttp.NewRouter(resourcehttp.RouterConfig{
		Handler: resourcehttp.NewHandler(svc, svc, svc, logger, nil),
		Logger:  logger,
		Introspector: stubIntrospector{result: &ports.IntrospectionResult{
			Active:   true,
			Subject:  "user-1",
			Scope:    "read",
			Audience: []string{testResource},
		}},
		Audience: testResource,
	})

	// Act
	w := get(t, router, "/resources/dpop-protected", map[string]string{
		"Authorization": "Bearer any-token",
	})

	// Assert
	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 — an unbound token has no proof to enforce; body = %s",
			w.Code, w.Body.String())
	}
}
