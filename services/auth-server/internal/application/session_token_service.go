package application

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/jedi-knights/go-platform/apperrors"

	"github.com/ocrosby/identity-platform-go/services/auth-server/internal/domain"
	"github.com/ocrosby/identity-platform-go/services/auth-server/internal/ports"
)

// SessionTokenService mints RS256 JWT access tokens for first-party apps
// whose end users sign in via an email + password form hosted by the
// relying app (not by login-ui). It is NOT an OAuth grant — it serves
// POST /internal/mint-session-token, deliberately outside /oauth/token,
// to sidestep the OAuth 2.1 debate about the deprecated password grant.
//
// The service composes three existing capabilities:
//   - ports.UserAuthenticator — credential validation against identity-service
//   - ports.UserClaimsFetcher — profile projection (email, name, email_verified)
//   - TokenGenerator          — the RS256 generator already used by every grant
//
// Audience is restricted to a conservative slug pattern. Env-driven
// allowlist of permitted audiences is deferred to a later slice.
type SessionTokenService struct {
	userAuth  ports.UserAuthenticator
	claims    ports.UserClaimsFetcher
	generator TokenGenerator
	issuer    string
	ttl       time.Duration
	// now is overrideable in tests. Production wiring leaves it as time.Now.
	now func() time.Time
}

// MintSessionTokenRequest is the service-layer input shape.
type MintSessionTokenRequest struct {
	Email    string
	Password string
	Audience string
}

// MintSessionTokenResponse is the service-layer output shape. The HTTP
// layer wraps this in the `{access_token, expires_in, token_type}` JSON
// envelope.
type MintSessionTokenResponse struct {
	AccessToken string
	ExpiresIn   int
}

// Service-layer sentinel errors. The HTTP layer maps each to a specific
// status code; callers in tests use errors.Is to recognise them.
var (
	// ErrInvalidAudience — audience is malformed (empty, wrong case, bad
	// chars, too long). Maps to HTTP 400.
	ErrInvalidAudience = errors.New("invalid audience")

	// ErrInvalidCredentials — identity-service rejected the email/password
	// pair (or the account is not permitted to authenticate). Maps to HTTP 401.
	ErrInvalidCredentials = errors.New("invalid credentials")

	// ErrIdentityUnavailable — identity-service returned an infrastructure
	// error. Maps to HTTP 502 so operators can distinguish a user-input
	// failure from a dependency outage.
	ErrIdentityUnavailable = errors.New("identity service unavailable")
)

// audiencePattern restricts audience to a conservative slug — lowercase
// first char, 1–32 total, alphanumeric + hyphen + underscore. The
// explicit allowlist of permitted audiences is tracked for a later slice.
var audiencePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

// NewSessionTokenService constructs the service. issuer is the "iss"
// claim stamped on every issued token (typically AUTH_JWT_ISSUER); ttl
// is the access-token lifetime.
func NewSessionTokenService(
	userAuth ports.UserAuthenticator,
	claims ports.UserClaimsFetcher,
	generator TokenGenerator,
	issuer string,
	ttl time.Duration,
) *SessionTokenService {
	return &SessionTokenService{
		userAuth:  userAuth,
		claims:    claims,
		generator: generator,
		issuer:    issuer,
		ttl:       ttl,
		now:       time.Now,
	}
}

// Mint issues a fresh access token. Errors are sentinel values wrapped
// via fmt.Errorf so the HTTP layer can map each to the right status.
func (s *SessionTokenService) Mint(ctx context.Context, req MintSessionTokenRequest) (*MintSessionTokenResponse, error) {
	if !audiencePattern.MatchString(req.Audience) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidAudience, req.Audience)
	}

	userID, err := s.userAuth.VerifyCredentials(ctx, req.Email, req.Password)
	if err != nil {
		return nil, mapIdentityError(err)
	}

	userClaims, err := s.claims.GetUserClaims(ctx, userID)
	if err != nil {
		return nil, mapIdentityError(err)
	}

	tokenID, err := newTokenID()
	if err != nil {
		return nil, fmt.Errorf("generating token id: %w", err)
	}

	now := s.now()
	token := &domain.Token{
		ID:        tokenID,
		Subject:   userClaims.Subject,
		Issuer:    s.issuer,
		Audience:  []string{req.Audience},
		ActorType: domain.ActorTypeUser,
		IssuedAt:  now,
		ExpiresAt: now.Add(s.ttl),
		TokenType: domain.TokenTypeBearer,
	}

	// Email, name, email_verified, and kind go onto the JWT as additional
	// private claims. kind:"user" lets validators distinguish human-user
	// tokens from M2M client-credentials tokens (which don't carry it).
	additional, err := buildSessionClaims(userClaims)
	if err != nil {
		return nil, fmt.Errorf("building session claims: %w", err)
	}
	token.AdditionalFields = additional

	signed, err := s.generator.Generate(ctx, token)
	if err != nil {
		return nil, fmt.Errorf("signing session token: %w", err)
	}

	return &MintSessionTokenResponse{
		AccessToken: signed,
		ExpiresIn:   int(s.ttl.Seconds()),
	}, nil
}

// mapIdentityError translates an identity-service / claims-fetcher error
// into one of the service sentinels so the HTTP layer can map cleanly to
// a status code.
func mapIdentityError(err error) error {
	var ae *apperrors.AppError
	if errors.As(err, &ae) && ae.Code() == apperrors.ErrCodeUnauthorized {
		return fmt.Errorf("%w: %v", ErrInvalidCredentials, err)
	}
	return fmt.Errorf("%w: %v", ErrIdentityUnavailable, err)
}

// newTokenID generates an opaque 128-bit random id used as the JWT "jti"
// claim. Same pattern as the existing grant strategies.
func newTokenID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// buildSessionClaims projects user profile fields onto JWT private
// claims. domain.Token.AdditionalFields is map[string]json.RawMessage —
// the RS256 generator lifts each entry onto jwtutil.Claims.AdditionalFields
// unchanged, so pre-encoding here lets the generator remain agnostic.
func buildSessionClaims(claims *ports.UserClaims) (map[string]json.RawMessage, error) {
	email, err := json.Marshal(claims.Email)
	if err != nil {
		return nil, err
	}
	name, err := json.Marshal(claims.Name)
	if err != nil {
		return nil, err
	}
	verified, err := json.Marshal(claims.EmailVerified)
	if err != nil {
		return nil, err
	}
	kind, err := json.Marshal("user")
	if err != nil {
		return nil, err
	}
	return map[string]json.RawMessage{
		"email":          email,
		"email_verified": verified,
		"name":           name,
		"kind":           kind,
	}, nil
}
