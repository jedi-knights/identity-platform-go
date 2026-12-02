package http

import (
	"strings"
)

// resourceRealm is the protection realm named in every WWW-Authenticate this
// service emits (RFC 6750 §3.1). It is also the document's resource_name, so
// the two cannot disagree.
const resourceRealm = "example-resource-service"

// The two authentication schemes this service challenges with: RFC 6750 §3's
// Bearer for anything about the token, RFC 9449 §7.1's DPoP for a failure
// about the proof — the distinction tells a client whether to retry with a
// different token or with a proof.
const (
	schemeBearer = "Bearer"
	schemeDPoP   = "DPoP"
)

// challenge builds the WWW-Authenticate values for this resource server.
//
// Before ADR-0031 the header was assembled inline at ten call sites and had
// already drifted into four variants. Centralising it is what makes the
// RFC 9728 §5.1 resource_metadata parameter reliable: a new rejection path
// gets the parameter by construction instead of by the author remembering.
//
// The zero value is usable and means "no metadata document is derivable" —
// the HS256 standalone-dev fallback, where RESOURCE_JWT_AUDIENCE is unset.
// In that state the headers are byte-for-byte what they were before
// ADR-0031, because a resource_metadata pointing at a route that was never
// registered would send a client to a 404.
type challenge struct {
	// metadataURL is the absolute RFC 9728 document URL. Empty omits the
	// parameter entirely.
	metadataURL string
}

// challengeParams are the optional members of a challenge beyond the scheme.
// Every field is omitted from the header when empty, so one builder covers
// all ten call sites — the bare realm-only challenge is this struct's zero
// value.
type challengeParams struct {
	// errorCode is an RFC 6750 §3.1 error code ("invalid_token",
	// "insufficient_scope", "server_error") or an RFC 9470 one
	// ("insufficient_user_authentication").
	errorCode string

	// description is error_description. Callers must pass a static,
	// developer-authored string — it is emitted inside a quoted-string, and
	// no caller interpolates request data into it.
	description string

	// scope is RFC 6750 §3.1's scope parameter, naming what the caller
	// needs. Set on insufficient_scope only.
	scope string

	// acrValues is RFC 9470 §3's parameter naming the authentication
	// context that would satisfy the request.
	acrValues string

	// algs is RFC 9449 §7.1's parameter listing the DPoP proof algorithms
	// this server accepts.
	algs string
}

// bearer builds a "Bearer" scheme challenge — the RFC 6750 §3 default for
// every rejection except a DPoP proof failure.
func (c challenge) bearer(p challengeParams) string {
	return c.header(schemeBearer, p)
}

// dpop builds a "DPoP" scheme challenge. RFC 9449 §7.1 requires the DPoP
// scheme rather than Bearer when the failure is about the proof itself, so a
// client knows to retry with a proof rather than with a different token.
func (c challenge) dpop(p challengeParams) string {
	return c.header(schemeDPoP, p)
}

// header assembles the value.
//
// The realm is emitted for Bearer only. RFC 9449 §7.1's DPoP challenges carry
// `algs` instead and the examples show no realm, which is also the shape this
// service emitted before ADR-0031 — keeping it means the only change to any
// existing header is the parameter appended at the end.
//
// Values are emitted inside quoted-strings. Every caller passes either a
// static literal or a value already rejected for quote, backslash, CR and LF
// at construction time (RequireScopeMiddleware and RequireACRMiddleware both
// panic on those), so no escaping happens here — a value that needed escaping
// would be a wiring bug, and failing loudly at startup beats silently
// mangling a header.
func (c challenge) header(scheme string, p challengeParams) string {
	// Built as a list and joined rather than appended with a leading
	// separator: the Bearer form opens with realm and the DPoP form opens
	// with algs, so "is this the first parameter" is not a property of any
	// single call site.
	params := make([]string, 0, 6)
	if scheme == schemeBearer {
		params = append(params, `realm="`+resourceRealm+`"`)
	}
	appendChallengeParam(&params, "algs", p.algs)
	appendChallengeParam(&params, "error", p.errorCode)
	appendChallengeParam(&params, "error_description", p.description)
	appendChallengeParam(&params, "scope", p.scope)
	appendChallengeParam(&params, "acr_values", p.acrValues)
	// RFC 9728 §5.1: where the client can read this resource's metadata.
	// Last so the pre-ADR-0031 prefix of every header is unchanged.
	appendChallengeParam(&params, "resource_metadata", c.metadataURL)

	if len(params) == 0 {
		return scheme
	}
	return scheme + " " + strings.Join(params, ", ")
}

// appendChallengeParam appends `name="value"` unless value is empty.
func appendChallengeParam(params *[]string, name, value string) {
	if value == "" {
		return
	}
	*params = append(*params, name+`="`+value+`"`)
}
