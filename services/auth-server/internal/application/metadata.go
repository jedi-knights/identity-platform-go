package application

import (
	"strings"

	"github.com/ocrosby/identity-platform-go/services/auth-server/internal/domain"
)

// MetadataBuilder constructs RFC 8414 + OIDC Discovery 1.0 metadata
// documents from running auth-server configuration. The builder is
// stateless and safe for concurrent use — every call recomputes against
// its captured inputs so a config reload only requires reconstructing
// the builder.
type MetadataBuilder struct {
	publicBaseURL        string
	issuer               string
	oidcIssuer           string
	signingAlg           string
	hasJWKS              bool
	hasOIDC              bool
	hasUserInfo          bool
	hasLoginUI           bool
	hasRegistration      bool
	registrationEndpoint string
	serviceDocs          string
	endSessionEndpoint   string
	scopes               []string
}

// MetadataBuilderConfig captures the inputs to [NewMetadataBuilder] so
// the constructor stays small and self-documenting.
type MetadataBuilderConfig struct {
	// PublicBaseURL is the absolute origin clients use to reach
	// auth-server (e.g. "https://auth.example.com"). Trailing slashes
	// are trimmed.
	PublicBaseURL string

	// Issuer is the value reported in the iss claim on access tokens.
	// Used as the OAuth metadata document's issuer field when OIDCIssuer
	// is unset.
	Issuer string

	// OIDCIssuer is the value reported in id_token's iss claim. When
	// non-empty, the OIDC Discovery document advertises this as its
	// issuer; the OAuth document still uses [Issuer].
	OIDCIssuer string

	// SigningAlg is the active JWT signing algorithm ("RS256" or
	// "HS256"). Determines the values surfaced in
	// id_token_signing_alg_values_supported.
	SigningAlg string

	// HasJWKS is true when the JWKS endpoint is wired (RS256 mode).
	HasJWKS bool

	// HasUserInfo is true when /userinfo is wired (OIDC mode + identity
	// service URL set).
	HasUserInfo bool

	// HasLoginUI is true when /oauth/authorize is fully wired with a
	// login-ui URL. When false the authorization_code grant is omitted
	// from grant_types_supported.
	HasLoginUI bool

	// RegistrationEndpoint advertises RFC 7591 DCR when set.
	RegistrationEndpoint string

	// ServiceDocumentation is an optional human-readable URL.
	ServiceDocumentation string

	// EndSessionEndpoint advertises OIDC RP-Initiated Logout 1.0 when
	// set. Typically the login-ui sign-out URL (ADR-0011). Emitted in
	// the OIDC document only.
	EndSessionEndpoint string

	// Scopes is the platform-wide list of OAuth scopes a client may
	// request — surfaced via scopes_supported. Default scopes ship in
	// [DefaultScopes] when this slice is empty.
	Scopes []string
}

// DefaultScopes is the platform-wide scope set per ADR-0010 + ADR-0012.
// OIDC scopes first, then resource scopes — clients that read the list
// in order get OIDC-aware behaviour by default.
var DefaultScopes = []string{"openid", "profile", "email", "read", "write"}

// DefaultClaims is the platform-wide claim set surfaced via
// claims_supported. Mirrors the claim shapes ADR-0010 emits in ID
// tokens; access tokens are a subset.
var DefaultClaims = []string{
	"sub", "iss", "aud", "exp", "iat", "nonce", "at_hash", "auth_time",
	"amr", "email", "email_verified", "name", "updated_at",
}

// NewMetadataBuilder returns a builder that will produce metadata
// documents reflecting the supplied configuration.
func NewMetadataBuilder(cfg MetadataBuilderConfig) *MetadataBuilder {
	scopes := cfg.Scopes
	if len(scopes) == 0 {
		scopes = DefaultScopes
	}
	return &MetadataBuilder{
		publicBaseURL:        strings.TrimRight(cfg.PublicBaseURL, "/"),
		issuer:               cfg.Issuer,
		oidcIssuer:           cfg.OIDCIssuer,
		signingAlg:           cfg.SigningAlg,
		hasJWKS:              cfg.HasJWKS,
		hasOIDC:              cfg.OIDCIssuer != "",
		hasUserInfo:          cfg.HasUserInfo,
		hasLoginUI:           cfg.HasLoginUI,
		hasRegistration:      cfg.RegistrationEndpoint != "",
		registrationEndpoint: cfg.RegistrationEndpoint,
		serviceDocs:          cfg.ServiceDocumentation,
		endSessionEndpoint:   cfg.EndSessionEndpoint,
		scopes:               scopes,
	}
}

// OAuthMetadata returns the RFC 8414 document. OIDC-specific fields
// (userinfo, subject_types, etc.) are omitted from this document — the
// OIDC discovery endpoint surfaces them via [OIDCMetadata].
func (b *MetadataBuilder) OAuthMetadata() *domain.AuthorizationServerMetadata {
	md := b.base()
	return md
}

// OIDCMetadata returns the OIDC Discovery 1.0 document. Falls back to
// the OAuth shape when OIDC is not enabled — the caller is expected to
// skip the OIDC discovery route entirely when OIDC is off, so this path
// exists mainly for symmetry with [OAuthMetadata].
func (b *MetadataBuilder) OIDCMetadata() *domain.AuthorizationServerMetadata {
	md := b.base()
	if !b.hasOIDC {
		return md
	}
	md.Issuer = b.oidcIssuer
	if b.hasUserInfo {
		md.UserInfoEndpoint = b.publicBaseURL + "/userinfo"
	}
	if b.endSessionEndpoint != "" {
		md.EndSessionEndpoint = b.endSessionEndpoint
	}
	md.SubjectTypesSupported = []string{"public"}
	md.IDTokenSigningAlgValuesSupported = idTokenSigningAlgs(b.signingAlg)
	md.ClaimsSupported = DefaultClaims
	md.ClaimTypesSupported = []string{"normal"}
	md.ResponseModesSupported = []string{"query"}
	md.AcrValuesSupported = []string{domain.AcrValuePassword}
	f := false
	md.RequestParameterSupported = &f
	md.RequestURIParameterSupported = &f
	md.RequireRequestURIRegistration = &f
	return md
}

// oauthIssuer resolves the RFC 8414 §2 issuer identifier for the OAuth
// metadata document. §2 requires an https URL with no query or fragment.
// JWTConfig.Issuer is a bare token-claim label ("identity-platform"), so
// it is the last resort rather than the first choice — preferring it is
// what produced the §2 violation ADR-0020 recorded as a known adjacent
// issue.
//
// Precedence is OIDCIssuer, then PublicBaseURL:
//
//   - OIDCIssuer wins so a deployment serving both discovery documents
//     advertises exactly one authorization-server identifier, and that
//     identifier is the same value RFC 9207 echoes as iss on every
//     authorization response (ADR-0020).
//   - PublicBaseURL is the non-OIDC fallback because it is the origin the
//     well-known path is served from, so RFC 8414 §3 resolution from the
//     advertised issuer round-trips back to this server.
//
// Both are already https URLs by construction; neither is validated here,
// because a bad value is an operator config error that belongs at startup,
// not a per-request branch.
func (b *MetadataBuilder) oauthIssuer() string {
	if b.oidcIssuer != "" {
		return b.oidcIssuer
	}
	if b.publicBaseURL != "" {
		return b.publicBaseURL
	}
	return b.issuer
}

// base composes the fields shared between the OAuth and OIDC documents.
// Conditional fields are populated based on the builder's snapshot of
// runtime config so the metadata reflects the live wiring rather than
// the operator's intent.
func (b *MetadataBuilder) base() *domain.AuthorizationServerMetadata {
	md := &domain.AuthorizationServerMetadata{
		Issuer:                b.oauthIssuer(),
		AuthorizationEndpoint: b.publicBaseURL + "/oauth/authorize",
		TokenEndpoint:         b.publicBaseURL + "/oauth/token",
		IntrospectionEndpoint: b.publicBaseURL + "/oauth/introspect",
		RevocationEndpoint:    b.publicBaseURL + "/oauth/revoke",
		// RFC 9126 §5, ADR-0021. Advertised unconditionally, matching
		// AuthorizationEndpoint/TokenEndpoint above — the URL is stable
		// even in configs where /oauth/par itself would 501 (login-ui
		// not wired), the same way AuthorizationEndpoint is advertised
		// even when /oauth/authorize would 501.
		PushedAuthorizationRequestEndpoint: b.publicBaseURL + "/oauth/par",
		DeviceAuthorizationEndpoint:        b.publicBaseURL + "/device_authorization",
		ResponseTypesSupported: []string{
			"code",
		},
		ScopesSupported:     b.scopes,
		GrantTypesSupported: grantTypesSupported(b.hasLoginUI),
		// private_key_jwt is RFC 7523 §11's registered value for
		// JWT-bearer client authentication (ADR-0023) — advertised
		// unconditionally, matching the other three values, since the
		// ClientAssertionValidator is wired whenever the container's
		// ClientAuthenticator also implements ports.ClientLookup (true
		// for both adapters this platform ships).
		TokenEndpointAuthMethodsSupported:         []string{"client_secret_basic", "client_secret_post", "none", "private_key_jwt"},
		IntrospectionEndpointAuthMethodsSupported: []string{"client_secret_basic", "client_secret_post", "bearer"},
		RevocationEndpointAuthMethodsSupported:    []string{"client_secret_basic", "client_secret_post"},
		CodeChallengeMethodsSupported:             []string{"S256"},
		UILocalesSupported:                        []string{"en"},
		AuthorizationDetailsTypesSupported:        append([]string(nil), domain.SupportedAuthorizationDetailTypes...),
		DPoPSigningAlgValuesSupported:             append([]string(nil), domain.SupportedDPoPSigningAlgs...),
	}
	if b.hasJWKS {
		md.JWKSURI = b.publicBaseURL + "/.well-known/jwks.json"
	}
	if b.hasRegistration {
		md.RegistrationEndpoint = b.registrationEndpoint
	}
	if b.serviceDocs != "" {
		md.ServiceDocumentation = b.serviceDocs
	}
	return md
}

// grantTypesSupported returns the grant types the auth-server currently
// accepts. authorization_code and device_code are included only when
// login-ui is wired — without it, /oauth/authorize returns 501 and
// /device_authorization returns 404, so no code from either flow could
// ever be approved, and advertising either grant would surprise clients.
// The RFC 8693 token-exchange URN is always advertised because the
// strategy is unconditionally registered (ADR-0016).
func grantTypesSupported(hasLoginUI bool) []string {
	out := []string{"client_credentials", "refresh_token", string(domain.GrantTypeTokenExchange), string(domain.GrantTypeSAML2Bearer)}
	if hasLoginUI {
		out = append(out, "authorization_code", string(domain.GrantTypeDeviceCode))
	}
	return out
}

// idTokenSigningAlgs returns the algorithms valid for ID-token
// signatures. RS256 mode publishes the RS256 alg; HS256 mode publishes
// HS256. The ADR allows both — the active mode is determined by
// JWTConfig.SigningAlg at runtime.
func idTokenSigningAlgs(active string) []string {
	switch active {
	case "RS256":
		return []string{"RS256"}
	case "HS256":
		return []string{"HS256"}
	default:
		return []string{"RS256"}
	}
}
