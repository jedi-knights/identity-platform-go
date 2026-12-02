// RFC 9728 Protected Resource Metadata generation (ADR-0031).
//
// The document is generated from the running configuration rather than
// hand-authored, for the reason ADR-0012 recorded on the authorization-server
// side: the common failure is changing a route and forgetting the document.
// Generating from the same values that drive request handling makes that
// drift impossible rather than merely discouraged.

package application

import (
	"fmt"

	"github.com/ocrosby/identity-platform-go/services/example-resource-service/internal/domain"
	"github.com/ocrosby/identity-platform-go/services/example-resource-service/internal/ports"
)

// bearerMethodHeader is RFC 6750 §2.1 — the Authorization request header.
// It is the only method the auth middleware reads: form-encoded (§2.2) and
// URI-query (§2.3) bodies are not accepted, and §2.3 is discouraged by
// RFC 6750 itself.
const bearerMethodHeader = "header"

// dpopSigningAlgs are the proof signing algorithms RequireDPoPMiddleware
// accepts. It mirrors auth-server's domain.SupportedDPoPSigningAlgs
// (ADR-0025) because a proof this service verifies has to be one the
// authorization server would have bound in the first place.
var dpopSigningAlgs = []string{"ES256", "RS256"}

// ProtectedResourceMetadataConfig captures the inputs to
// [NewProtectedResourceMetadataProvider], mirroring ADR-0012's
// MetadataBuilderConfig shape on the authorization-server side.
type ProtectedResourceMetadataConfig struct {
	// Resource is the resource identifier — RESOURCE_JWT_AUDIENCE, the same
	// value the auth middleware validates `aud` against. REQUIRED.
	Resource string

	// AuthorizationServer is the issuer whose tokens this resource accepts
	// — RESOURCE_JWT_ISSUER. Empty in the HS256 standalone-dev fallback, in
	// which case authorization_servers is omitted entirely.
	AuthorizationServer string

	// ScopesSupported are the scopes the router actually enforces. Supplied
	// by the caller from the routing table rather than written here, so a
	// new route with a new scope cannot be silently omitted.
	ScopesSupported []string

	// ResourceName is the human-readable name — the same value every
	// WWW-Authenticate header uses as its realm.
	ResourceName string

	// ResourceDocumentation is an optional human-readable URL, mirroring
	// ADR-0012's service_documentation.
	ResourceDocumentation string

	// RequireHTTPS is true in production, where a cleartext resource
	// identifier is refused outright. In development `http` is accepted on
	// loopback.
	RequireHTTPS bool
}

// ProtectedResourceMetadataProvider serves this service's RFC 9728 document
// and the URLs derived from its resource identifier.
//
// Safe for concurrent use: every field is read-only after construction, and
// the document is built once at startup because every value in it comes from
// configuration that cannot change without a restart.
type ProtectedResourceMetadataProvider struct {
	metadata      *domain.ProtectedResourceMetadata
	wellKnownPath string
	metadataURL   string
}

// NewProtectedResourceMetadataProvider validates the resource identifier and
// builds the document.
//
// The validation is ADR-0031's first startup check and is why this returns an
// error rather than panicking: an identifier that is not a well-formed
// absolute URI cannot produce a correct well-known path or a usable
// `resource_metadata` parameter, so the service must refuse to start rather
// than serve a document clients cannot act on.
//
// ADR-0031's second check — that scopes_supported matches what the router
// enforces — has no assertion here by design. The scopes are *derived* from
// the routing table (see the http package's ProtectedResourceScopes), so
// there are not two lists to compare; a route declared without a scope fails
// at router construction instead. A structural guarantee beats an equality
// check that could only ever compare a value against itself.
func NewProtectedResourceMetadataProvider(cfg ProtectedResourceMetadataConfig) (*ProtectedResourceMetadataProvider, error) {
	if err := domain.ValidateResourceIdentifier(cfg.Resource, cfg.RequireHTTPS); err != nil {
		return nil, fmt.Errorf("protected resource metadata: %w", err)
	}
	path, err := domain.WellKnownPath(cfg.Resource)
	if err != nil {
		return nil, fmt.Errorf("protected resource metadata: %w", err)
	}
	metadataURL, err := domain.MetadataURL(cfg.Resource)
	if err != nil {
		return nil, fmt.Errorf("protected resource metadata: %w", err)
	}

	var authorizationServers []string
	if cfg.AuthorizationServer != "" {
		authorizationServers = []string{cfg.AuthorizationServer}
	}

	return &ProtectedResourceMetadataProvider{
		metadata: &domain.ProtectedResourceMetadata{
			Resource:                      cfg.Resource,
			AuthorizationServers:          authorizationServers,
			ScopesSupported:               cfg.ScopesSupported,
			BearerMethodsSupported:        []string{bearerMethodHeader},
			DPoPSigningAlgValuesSupported: dpopSigningAlgs,
			// Per route, not service-wide — RequireDPoPMiddleware is on
			// GET /resources/dpop-protected only. RFC 9728 has no per-route
			// granularity, so a client discovers that route's requirement
			// from its 401 rather than from here.
			DPoPBoundAccessTokensRequired: false,
			ResourceName:                  cfg.ResourceName,
			ResourceDocumentation:         cfg.ResourceDocumentation,
		},
		wellKnownPath: path,
		metadataURL:   metadataURL,
	}, nil
}

// Metadata returns the document. The returned pointer is shared and must not
// be mutated — it is marshaled directly onto the response.
func (p *ProtectedResourceMetadataProvider) Metadata() *domain.ProtectedResourceMetadata {
	return p.metadata
}

// WellKnownPath returns the request path this document is served from, per
// RFC 9728 §3.1's path-insertion rule.
func (p *ProtectedResourceMetadataProvider) WellKnownPath() string {
	return p.wellKnownPath
}

// MetadataURL returns the absolute document URL, for the RFC 9728 §5.1
// `resource_metadata` challenge parameter.
func (p *ProtectedResourceMetadataProvider) MetadataURL() string {
	return p.metadataURL
}

// Compile-time interface check per ADR-0005 — catches drift at the
// declaration site and marks the swap point for an alternative provider.
var _ ports.ProtectedResourceMetadataProvider = (*ProtectedResourceMetadataProvider)(nil)
