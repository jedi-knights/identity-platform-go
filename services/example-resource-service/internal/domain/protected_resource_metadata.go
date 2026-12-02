// RFC 9728 Protected Resource Metadata (ADR-0031).
//
// The symmetric half of auth-server's ADR-0012 discovery documents: a client
// holding only this service's URL can read this document, learn which
// authorization server to go to and which scopes gate the routes, and then
// read that server's metadata to construct a correct token request.
//
// Protected-resource metadata describes a *resource*, and there is one
// document per protected resource — not per deployment, and not per
// authorization server. That asymmetry with ADR-0012 is a property of the
// RFC, and it is why the document is served from here rather than from
// auth-server.

package domain

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// WellKnownSegment is the RFC 9728 §3.1 well-known URI suffix, without a
// trailing slash. Exported so the router can register the route and the
// handler can recognise it without restating the literal.
const WellKnownSegment = "/.well-known/oauth-protected-resource"

// ErrInvalidResourceIdentifier is returned when the configured resource
// identifier is not a usable RFC 9728 §2 resource identifier. The HTTP layer
// never sees it — it is a startup failure, not a request failure.
var ErrInvalidResourceIdentifier = errors.New("invalid resource identifier")

// ProtectedResourceMetadata is the RFC 9728 §2 metadata document.
//
// The field set is deliberately narrower than the RFC's: every member the
// spec defines but this service does not emit is listed in ADR-0031's Fields
// section with the reason, rather than being absent by oversight. The two
// worth repeating here because they look like obvious additions:
//
//   - jwks_uri means keys the *resource* signs its own responses with. This
//     service signs nothing. RESOURCE_JWT_JWKS_URL holds the *authorization
//     server's* verification keys, so emitting it would point clients at the
//     wrong party's key set.
//   - authorization_details_types_supported would claim this service checks
//     RFC 9396 authorization_details. There is no RAR-aware middleware here,
//     so the claim would be false in the direction that matters.
type ProtectedResourceMetadata struct {
	// Resource is REQUIRED by RFC 9728 §2 — the resource identifier this
	// document describes. Identical to the value the auth middleware
	// validates `aud` against, so "the token's audience" and "the
	// resource's identifier" cannot disagree.
	Resource string `json:"resource"`

	// AuthorizationServers names the issuers whose tokens this resource
	// accepts. Omitted entirely when no issuer is configured — that is the
	// HS256 standalone-dev fallback, which has no authorization server to
	// name, and an empty array would tell a client to look somewhere.
	AuthorizationServers []string `json:"authorization_servers,omitempty"`

	ScopesSupported []string `json:"scopes_supported,omitempty"`

	// BearerMethodsSupported is RFC 6750 §2.1 only. The middleware reads
	// the Authorization header and nothing else; form-encoded (§2.2) and
	// URI-query (§2.3) are not accepted, and §2.3 is discouraged by
	// RFC 6750 itself.
	BearerMethodsSupported []string `json:"bearer_methods_supported,omitempty"`

	DPoPSigningAlgValuesSupported []string `json:"dpop_signing_alg_values_supported,omitempty"`

	// DPoPBoundAccessTokensRequired is emitted even when false — no
	// omitempty. DPoP is enforced per route here, not service-wide, so
	// false is the accurate service-level answer and a client needs to see
	// it stated rather than inferred from an absent member.
	DPoPBoundAccessTokensRequired bool `json:"dpop_bound_access_tokens_required"`

	ResourceName          string `json:"resource_name,omitempty"`
	ResourceDocumentation string `json:"resource_documentation,omitempty"`
}

// ValidateResourceIdentifier reports whether raw is a usable RFC 9728 §2
// resource identifier for a deployment.
//
// The syntax rule — absolute URI, no fragment — is deliberately the same one
// auth-server's ADR-0030 applies to the `resource` request parameter. That is
// not a coincidence: the value a client sends as `resource` is the value this
// document publishes, and the two have to agree byte-for-byte for audience
// validation to mean anything.
//
// requireHTTPS is true in production. In development `http` is accepted on
// loopback only — a cleartext identifier for a real host would publish an
// authorization target reachable over an unprotected channel.
func ValidateResourceIdentifier(raw string, requireHTTPS bool) error {
	u, err := parseResourceIdentifier(raw)
	if err != nil {
		return err
	}
	return validateResourceScheme(u, raw, requireHTTPS)
}

// validateResourceScheme enforces the transport rule: https always, http on
// loopback in development only.
func validateResourceScheme(u *url.URL, raw string, requireHTTPS bool) error {
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if requireHTTPS {
			return fmt.Errorf("%w: %q must use https in production", ErrInvalidResourceIdentifier, raw)
		}
		if !isLoopbackHost(u.Hostname()) {
			return fmt.Errorf(
				"%w: %q may only use http on loopback (localhost, 127.0.0.1, ::1)",
				ErrInvalidResourceIdentifier, raw)
		}
		return nil
	default:
		return fmt.Errorf("%w: %q must use the https or http scheme", ErrInvalidResourceIdentifier, raw)
	}
}

// isLoopbackHost reports whether host is one of the three loopback spellings
// a local development deployment uses. Matched by name rather than resolved,
// because resolution at startup would depend on the host's DNS.
func isLoopbackHost(host string) bool {
	switch host {
	case "localhost", "127.0.0.1", "::1":
		return true
	default:
		return false
	}
}

// WellKnownPath returns the request path this resource's metadata document
// is served from, per RFC 9728 §3.1.
//
// The RFC specifies **path insertion**, not suffixing: the well-known segment
// goes between the host and the resource's own path, so
// `https://api.example.com/v1` is served from
// `/.well-known/oauth-protected-resource/v1` — not `/v1/.well-known/…`. This
// is the opposite of the intuitive reading and is the single most common
// implementation error for this RFC.
//
// The identifier is validated for syntax only; the https/http decision
// belongs to the deployment and is made by ValidateResourceIdentifier at
// startup, so this stays usable from a test or a tool with no environment.
func WellKnownPath(resource string) (string, error) {
	u, err := parseResourceIdentifier(resource)
	if err != nil {
		return "", err
	}
	// A bare "/" is not a path component — the document for
	// "https://api.example.com/" belongs at the unsuffixed well-known path,
	// the same as for "https://api.example.com".
	suffix := strings.TrimSuffix(u.EscapedPath(), "/")
	return WellKnownSegment + suffix, nil
}

// MetadataURL returns the absolute URL of this resource's metadata document
// — the value the WWW-Authenticate `resource_metadata` parameter carries per
// RFC 9728 §5.1.
func MetadataURL(resource string) (string, error) {
	u, err := parseResourceIdentifier(resource)
	if err != nil {
		return "", err
	}
	path, err := WellKnownPath(resource)
	if err != nil {
		return "", err
	}
	return u.Scheme + "://" + u.Host + path, nil
}

// parseResourceIdentifier parses raw and checks the syntax rules that hold
// regardless of deployment — absolute, has a host, no fragment. The scheme
// policy is deliberately not applied here; see WellKnownPath.
func parseResourceIdentifier(raw string) (*url.URL, error) {
	if raw == "" {
		return nil, fmt.Errorf("%w: must not be empty", ErrInvalidResourceIdentifier)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %q is not a URI: %s", ErrInvalidResourceIdentifier, raw, err)
	}
	if !u.IsAbs() || u.Host == "" {
		return nil, fmt.Errorf("%w: %q must be an absolute URI with a host", ErrInvalidResourceIdentifier, raw)
	}
	// url.Parse reports a trailing "#" as an empty Fragment, so the raw
	// string is checked too — RFC 3986 treats it as an (empty) fragment
	// component either way, and RFC 9728 §2 forbids one.
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return nil, fmt.Errorf("%w: %q must not contain a fragment", ErrInvalidResourceIdentifier, raw)
	}
	return u, nil
}
