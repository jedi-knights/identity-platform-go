package domain

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"
)

// ErrTokenNotFound is the sentinel returned by TokenRepository implementations
// when no token matches the given raw value. Callers use errors.Is to detect it.
var ErrTokenNotFound = errors.New("token not found")

// TokenType represents the type of token.
type TokenType string

const (
	// TokenTypeBearer is the RFC 6750 token type value. RFC 6750 §6.1.1 specifies
	// the registered "Bearer" value with a capital B — this matches what must appear
	// in the token_type field of RFC 6749 §5.1 token responses.
	TokenTypeBearer TokenType = "Bearer"
	TokenTypeOpaque TokenType = "opaque"

	// TokenTypeDPoP is the RFC 9449 §5 token type value returned instead
	// of "Bearer" when the token endpoint validated a DPoP proof for this
	// token (ADR-0025).
	TokenTypeDPoP TokenType = "DPoP"
)

// AcrValuePassword is the only RFC 9470 / OIDC "acr" value this platform's
// single authentication method (login-ui's password form) can ever satisfy
// (ADR-0024). Stamped unconditionally onto every token an authorization_code
// redemption issues; absent from client_credentials/refresh_token/
// token_exchange tokens, which have no user behind them for an
// authentication-context claim to describe.
const AcrValuePassword = "pwd"

// SupportedDPoPSigningAlgs are the DPoP proof JWT signing algorithms this
// platform accepts (ADR-0025), advertised via
// dpop_signing_alg_values_supported in authorization server metadata.
var SupportedDPoPSigningAlgs = []string{"ES256", "RS256"}

// Token represents an issued OAuth token.
//
// ActorType + AgentID (ADR-0015) classify the principal kind on the
// issued token. ActorType is "user" | "service" | "agent" matching the
// audit envelope and the jwtutil.Claims field of the same name; AgentID
// is set when ActorType is "agent" and equals the OAuth client_id today.
// Both are empty for tokens minted before ADR-0015 implementation.
type Token struct {
	ID          string
	ClientID    string
	Subject     string
	Issuer      string
	Audience    []string // RFC 9068 §2.2: resource server identifiers; nil when not set
	Scopes      []string
	Roles       []string // RBAC roles embedded in JWT; resolved at issuance
	Permissions []string // resolved permissions ("resource:action"); resolved at issuance
	ActorType   ActorType
	AgentID     string

	// ActiveAccountID is the entitlements-service account the subject
	// has currently selected as their working context (Epic 7 / E7-S3c).
	// Set only for tokens minted for a real user (ActorType == user);
	// empty for service tokens, agents without a delegating user, and
	// every path where identity-service is unwired or the user has not
	// chosen an active account. Lifted onto the issued JWT via
	// jwtutil.Claims.ActiveAccountID (omitempty drops the claim when
	// this field is empty).
	ActiveAccountID string

	// Act is the RFC 8693 §4.1 delegation chain. Populated by the
	// token-exchange strategy by prepending the current actor to the
	// subject_token's chain; nil for every other grant type. Stored on
	// the domain Token so the audit emitter can record chain depth and
	// the token generator can lift it into the issued JWT.
	Act *Actor

	// AuthorizationDetails is the RFC 9396 §7 granted-details array
	// per ADR-0017. Set by the grant strategies when the caller
	// supplied the parameter; the RS256 token generator lifts it onto
	// the issued JWT and the introspection projection surfaces it for
	// resource servers that opt into the richer enforcement model.
	AuthorizationDetails []AuthorizationDetail

	// Acr is the RFC 9470 / OIDC authentication-context-class-reference
	// value satisfied when this token was issued (ADR-0024). Set to
	// AcrValuePassword by AuthorizationCodeStrategy; empty for every
	// other grant. Deliberately NOT lifted onto the issued JWT itself
	// (go-platform/jwtutil's Claims has no acr field, and this repo does
	// not own that module) — surfaced only via IntrospectResponse.Acr,
	// which this repo does own.
	Acr string

	// JKT is the RFC 7638 thumbprint of the client's DPoP proof public key
	// (ADR-0025), set only when the token endpoint validated a DPoP proof
	// for this token. Empty for ordinary bearer tokens. Never lifted onto
	// the signed JWT itself — go-platform/jwtutil.Claims has no field for
	// it — surfaced instead via IntrospectResponse.CNF, mirroring how Acr
	// (ADR-0024) and AuthorizationDetails (ADR-0017) already cross that
	// same boundary.
	JKT string

	// AdditionalFields carries RFC 7519 §4.2 private claim names
	// (URI-prefixed keys such as "https://thecutline.app/plan_scope")
	// that the issuing deploy needs on the JWT but jwtutil does not
	// natively model. Lifted onto jwtutil.Claims.AdditionalFields by
	// RS256TokenGenerator.Generate. Populated upstream by a wrapping
	// generator (see plan_scope_generator.go) when the deploy opts in
	// via AUTH_JWT_PLAN_SCOPE_CLAIM_NAMESPACE; empty otherwise, which
	// is wire-compatible with every pre-change caller.
	AdditionalFields map[string]json.RawMessage

	ExpiresAt time.Time
	IssuedAt  time.Time
	TokenType TokenType
	Raw       string // JWT string or opaque token
}

// Actor is one hop of the RFC 8693 §4.1 actor chain (ADR-0016).
// Mirrors jwtutil.Actor; kept separate so the domain layer does not
// take a hard dependency on the jwt encoder.
type Actor struct {
	Sub       string
	ActorType ActorType
	AgentID   string
	ClientID  string
	Act       *Actor
}

// Depth reports the length of the actor chain rooted at a. A nil
// receiver returns 0.
func (a *Actor) Depth() int {
	d := 0
	for cursor := a; cursor != nil; cursor = cursor.Act {
		d++
	}
	return d
}

// IsExpired reports whether the token is expired relative to the current wall clock.
// Prefer IsExpiredAt in tests and anywhere a stable time reference is needed.
func (t *Token) IsExpired() bool {
	return time.Now().After(t.ExpiresAt)
}

// IsExpiredAt reports whether the token is expired relative to the given time.
// Prefer this over IsExpired in tests to allow time injection.
func (t *Token) IsExpiredAt(now time.Time) bool {
	return now.After(t.ExpiresAt)
}

// HasScope reports whether the token was issued with the named scope.
func (t *Token) HasScope(scope string) bool {
	return slices.Contains(t.Scopes, scope)
}

// TokenRepository is the port for token persistence.
type TokenRepository interface {
	Save(ctx context.Context, token *Token) error
	FindByRaw(ctx context.Context, raw string) (*Token, error)
	Delete(ctx context.Context, raw string) error
}

// ErrRefreshTokenNotFound is returned by RefreshTokenRepository when no refresh
// token matches the given raw value.
var ErrRefreshTokenNotFound = errors.New("refresh token not found")

// RefreshToken represents an opaque refresh token issued alongside an access token.
// Refresh tokens are stored server-side (Redis) and rotated on each use per RFC 6749 §6.
// The client_credentials grant issues refresh tokens so the full grant flow can be
// demonstrated; RFC 6749 §4.4.3 says SHOULD NOT, which is advisory — this reference
// implementation issues them to make the flow testable.
type RefreshToken struct {
	ID        string
	Raw       string // opaque random hex value — never a JWT
	ClientID  string
	Subject   string
	Scopes    []string

	// Resources records the RFC 8707 resource indicators the original
	// grant was authorized for (ADR-0030). A refresh may narrow to a
	// subset of these but never widen beyond them — RFC 8707 §2 lets a
	// refresh request name a subset of the originally authorized
	// resources. Rotation copies the field forward, so the restriction
	// survives every refresh rather than decaying after the first.
	// Nil for grants that bound no resource.
	Resources []string

	IssuedAt  time.Time
	ExpiresAt time.Time
}

// RefreshTokenRepository is the port for refresh token persistence.
type RefreshTokenRepository interface {
	Save(ctx context.Context, token *RefreshToken) error
	FindByRaw(ctx context.Context, raw string) (*RefreshToken, error)
	Delete(ctx context.Context, raw string) error
}

// IntrospectResponse is the result of token introspection per RFC 7662.
// JTI and Audience are RFC 7662 §2.2 standard fields; both are omitted when empty.
type IntrospectResponse struct {
	Active    bool     `json:"active"`
	ClientID  string   `json:"client_id,omitempty"`
	Subject   string   `json:"sub,omitempty"`
	Issuer    string   `json:"iss,omitempty"`
	Scope     string   `json:"scope,omitempty"`
	ExpiresAt int64    `json:"exp,omitempty"`
	IssuedAt  int64    `json:"iat,omitempty"`
	TokenType string   `json:"token_type,omitempty"`
	JTI       string   `json:"jti,omitempty"`
	Audience  []string `json:"aud,omitempty"`

	// AuthorizationDetails echoes the RFC 9396 §10.1 granted-details
	// array. Omitted when empty so RAR-unaware resource servers see
	// the same shape they always have.
	AuthorizationDetails []json.RawMessage `json:"authorization_details,omitempty"`

	// Acr echoes domain.Token.Acr — the RFC 9470 / OIDC authentication-
	// context-class-reference value satisfied at issuance (ADR-0024).
	// Omitted when empty (every grant except authorization_code).
	Acr string `json:"acr,omitempty"`

	// CNF echoes the RFC 9449 §6.1 / RFC 7800 confirmation claim for
	// DPoP-bound tokens (ADR-0025). Nil — and therefore omitted — for
	// ordinary bearer tokens.
	CNF *Confirmation `json:"cnf,omitempty"`
}

// Confirmation is the RFC 7800 "cnf" claim shape carrying a DPoP proof-key
// thumbprint (RFC 9449 §6.1).
type Confirmation struct {
	JKT string `json:"jkt"`
}
