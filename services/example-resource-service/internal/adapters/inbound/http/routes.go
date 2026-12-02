package http

import (
	"net/http"

	httpSwagger "github.com/swaggo/http-swagger/v2"

	"github.com/jedi-knights/go-logging/pkg/logging"

	"github.com/jedi-knights/go-platform/httpmw"
	"github.com/jedi-knights/go-platform/jwtutil"

	_ "github.com/ocrosby/identity-platform-go/services/example-resource-service/docs"
	"github.com/ocrosby/identity-platform-go/services/example-resource-service/internal/domain"
	"github.com/ocrosby/identity-platform-go/services/example-resource-service/internal/ports"
)

// scopeByRoute declares the scope each protected route requires.
//
// This is the single source of truth for two things that must never disagree:
// the RequireScopeMiddleware wiring in NewRouter, and the scopes_supported
// member of the RFC 9728 document (ADR-0031). Declaring routes' scopes as data
// is what makes the advertised list *derived* rather than hand-maintained — a
// route added without a scope fails at router construction instead of silently
// going unadvertised.
//
// Order is the registration order, and ProtectedResourceScopes preserves it,
// so the document lists scopes in the order a reader of this file would expect.
var scopeByRoute = []struct {
	pattern string
	scope   string
}{
	{pattern: "GET /resources", scope: "read"},
	{pattern: "GET /resources/{id}", scope: "read"},
	{pattern: "POST /resources", scope: "write"},
	{pattern: "GET /resources/sensitive", scope: "read"},
	{pattern: "GET /resources/dpop-protected", scope: "read"},
}

// ProtectedResourceScopes returns the distinct scopes the protected routes
// enforce, in first-appearance order — the value for the RFC 9728 document's
// scopes_supported (ADR-0031).
//
// O(n) over a compile-time-fixed table; the linear membership scan is over a
// list that cannot exceed len(scopeByRoute) and needs no set.
func ProtectedResourceScopes() []string {
	scopes := make([]string, 0, len(scopeByRoute))
	for _, route := range scopeByRoute {
		if !containsString(scopes, route.scope) {
			scopes = append(scopes, route.scope)
		}
	}
	return scopes
}

func containsString(haystack []string, needle string) bool {
	for _, s := range haystack {
		if s == needle {
			return true
		}
	}
	return false
}

// scopeFor returns the scope declared for pattern.
//
// Panics when the pattern is not declared — that is a wiring mistake, not a
// runtime condition, and it is the structural form of ADR-0031's "advertised
// scopes match what the router enforces" check: a new route cannot be
// registered without appearing in the table the document is built from.
func scopeFor(pattern string) string {
	for _, route := range scopeByRoute {
		if route.pattern == pattern {
			return route.scope
		}
	}
	panic("http: route " + pattern + " has no scope declared in scopeByRoute")
}

// RouterConfig holds NewRouter's inputs.
//
// A struct rather than a parameter list because the set had already grown to
// seven, two of them adjacent same-typed strings (audience, issuer) that a
// caller could silently transpose. Mirrors the Config-struct convention
// auth-server already uses for AuthorizeConfig and MetadataBuilderConfig.
type RouterConfig struct {
	// Handler supplies the resource endpoints. Required.
	Handler *Handler

	// Logger is used by the middleware chain and the auth middlewares.
	// Required.
	Logger logging.Logger

	// SigningKey is the HS256 secret for the standalone-dev fallback, used
	// only when neither Introspector nor KeySource is set.
	SigningKey []byte

	// KeySource resolves RS256 verification keys (typically a JWKS
	// fetcher). Selected over SigningKey when non-nil.
	KeySource jwtutil.KeySource

	// Introspector calls token-introspection-service. Selected over both
	// of the above when non-nil, because it is the only path that honours
	// revocation.
	Introspector ports.TokenIntrospector

	// Audience is validated against the token's aud claim (RFC 9068 §2.2).
	// Empty disables the check.
	Audience string

	// Issuer is validated against the iss claim on the local paths only
	// (RFC 8725 §3.8). Empty disables the check.
	Issuer string

	// Metadata supplies the RFC 9728 document (ADR-0031). Nil in the
	// standalone-dev fallback where no resource identifier is configured:
	// the well-known route is then not registered at all, and every
	// WWW-Authenticate stays exactly as it was before ADR-0031 rather than
	// carrying a resource_metadata pointing at a 404.
	Metadata ports.ProtectedResourceMetadataProvider
}

// NewRouter sets up HTTP routes with auth and scope middleware (Chain of
// Responsibility).
//
// Auth middleware selection (in priority order):
//  1. Introspector != nil  → IntrospectionAuthMiddleware (handles revocation)
//  2. KeySource != nil     → RS256AuthMiddleware (local RS256 + JWKS)
//  3. otherwise            → JWTAuthMiddleware (legacy HS256 with shared secret)
func NewRouter(cfg RouterConfig) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /health", cfg.Handler.Health)
	mux.Handle("GET /swagger/", httpSwagger.Handler(
		httpSwagger.URL("/swagger/doc.json"),
	))
	registerProtectedResourceMetadata(mux, cfg.Metadata)

	// Every rejection path's WWW-Authenticate is built from this, so the
	// RFC 9728 §5.1 resource_metadata parameter reaches all of them.
	ch := newChallenge(cfg.Metadata)

	// Select the auth middleware. Introspection wins because it is the only
	// path that honours revocation; JWKS next for asymmetric local validation;
	// HS256 last for legacy / standalone-dev mode.
	var authMiddleware func(http.Handler) http.Handler
	switch {
	case cfg.Introspector != nil:
		authMiddleware = IntrospectionAuthMiddleware(cfg.Introspector, cfg.Logger, cfg.Audience, ch)
	case cfg.KeySource != nil:
		authMiddleware = RS256AuthMiddleware(cfg.KeySource, cfg.Audience, cfg.Issuer, cfg.Logger, ch)
	default:
		authMiddleware = JWTAuthMiddleware(cfg.SigningKey, cfg.Audience, cfg.Issuer, cfg.Logger, ch)
	}

	// protect wires a route's full chain — auth, then the scope declared for
	// it in scopeByRoute, then any route-specific requirement, then the
	// handler. Taking the scope from the table rather than from the call site
	// is what keeps the mux registration and scopes_supported in step.
	protect := func(pattern string, extra func(http.Handler) http.Handler, h http.HandlerFunc) {
		var inner http.Handler = h
		if extra != nil {
			inner = extra(inner)
		}
		mux.Handle(pattern, authMiddleware(RequireScopeMiddleware(scopeFor(pattern), ch)(inner)))
	}

	protect("GET /resources", nil, cfg.Handler.ListResources)
	protect("GET /resources/{id}", nil, cfg.Handler.GetResource)
	protect("POST /resources", nil, cfg.Handler.CreateResource)

	// GET /resources/sensitive demonstrates RFC 9470 step-up authentication
	// (ADR-0024 in identity-platform-go's auth-server): reads the same
	// resource collection as GET /resources, but additionally requires the
	// "pwd" authentication-context value. See middleware.go's
	// RequireACRMiddleware doc comment for why this can't be demonstrated
	// end-to-end against the real token-introspection-service topology today.
	//
	// The acr requirement has no RFC 9728 field, so it is not discoverable
	// from the metadata document — RFC 9470 communicates it in the challenge
	// at request time instead. Recorded in ADR-0031 so a future reader does
	// not go looking for a member to put it in.
	protect("GET /resources/sensitive", RequireACRMiddleware("pwd", ch), cfg.Handler.ListResources)

	// GET /resources/dpop-protected demonstrates RFC 9449 DPoP proof-of-
	// possession enforcement (ADR-0025 in identity-platform-go's
	// auth-server): reads the same resource collection as GET /resources,
	// but additionally requires a matching DPoP proof for any token bound
	// via cnf.jkt. See dpop.go's RequireDPoPMiddleware doc comment for why
	// this can't be demonstrated end-to-end against the real
	// token-introspection-service topology today.
	//
	// This is the route dpop_bound_access_tokens_required cannot describe:
	// RFC 9728 has no per-route granularity, so the document reports false
	// for the service and a client discovers this route's requirement from
	// its 401.
	protect("GET /resources/dpop-protected", RequireDPoPMiddleware(cfg.Logger, ch), cfg.Handler.ListResources)

	// Stack orders RequestID → TraceID → Recovery → Logging; the ID layers
	// are outermost so Logging and Recovery see them in context.
	return httpmw.Stack(cfg.Logger)(mux)
}

// registerProtectedResourceMetadata registers the RFC 9728 well-known route,
// or nothing at all when no resource identifier is configured.
//
// Both the exact segment and its prefix form are registered. RFC 9728 §3.1
// inserts the resource's path *after* the well-known segment, so a resource
// identified as `https://api.example.com/v1` is served from
// `/.well-known/oauth-protected-resource/v1`; registering only the exact
// pattern would miss it, and registering only the prefix would make Go's mux
// 301-redirect the unsuffixed form. The handler then answers on exactly one
// path and 404s the rest.
func registerProtectedResourceMetadata(mux *http.ServeMux, metadata ports.ProtectedResourceMetadataProvider) {
	if metadata == nil {
		return
	}
	h := NewProtectedResourceMetadataHandler(metadata)
	mux.HandleFunc("GET "+domain.WellKnownSegment, h.Get)
	mux.HandleFunc("GET "+domain.WellKnownSegment+"/", h.Get)
}
