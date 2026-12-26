package application

import (
	"context"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jedi-knights/go-platform/jwtutil"

	"github.com/ocrosby/identity-platform-go/services/auth-server/internal/domain"
)

// IDTokenIssuance is the request body NewIDTokenGenerator.Generate consumes.
// The caller (AuthorizationCodeStrategy) is responsible for populating the
// fields appropriate to the granted scopes — the issuer copies what it
// receives without re-checking scope membership. Compositional split.
type IDTokenIssuance struct {
	Subject  string
	Audience string // client_id of the relying party (OIDC §2)
	Nonce    string
	AtHash   string
	AuthTime time.Time
	AMR      []string

	// Profile / email claims. Empty fields are omitted from the issued ID
	// token via the omitempty tag on IDClaims.
	Email         string
	EmailVerified *bool
	Name          string
	UpdatedAt     time.Time

	// ActiveAccountID mirrors the access-token active_account_id claim on
	// the ID token so an OIDC client (login-ui) sees the same "which
	// account am I acting for" value without introspecting the paired
	// access token (Epic 7 / E7-S3c). Empty omits the claim.
	ActiveAccountID string

	// PlanIDs carries the identity-platform plan ids active on the
	// user's currently-selected account (Epic 8 / E8-S4). OIDC relying
	// parties (Touchline first) mirror this into their local users
	// table so plan-gated UI decisions resolve from a local lookup
	// instead of a per-request entitlements-service round trip. Nil /
	// empty slice omits the claim via omitempty.
	PlanIDs []string

	// Entitlements carries the per-(user × app) entitlement projection
	// identity-platform-go ADR-0028 Decision 2 names as the coarse
	// claim relying parties read to gate app access (first consumer:
	// Aurora's workspace middleware). Populated from entitlements-
	// service GET /users/{user_id}/entitlements via the outbound
	// UserEntitlementsFetcher. Nil / empty map omits the claim.
	Entitlements map[string]domain.EntitlementClaim

	IssuedAt  time.Time
	ExpiresAt time.Time
}

// IDTokenGenerator issues OIDC ID tokens signed with RS256 against the same
// KeySet auth-server's access tokens use. The issuer URL is taken from
// AUTH_OIDC_ISSUER (ADR-0010) and copied into the iss claim verbatim — the
// caller is responsible for ensuring the configured value matches what the
// JWKS metadata (ADR-0012) advertises.
type IDTokenGenerator struct {
	keys   *domain.KeySet
	issuer string
}

// NewIDTokenGenerator wires the generator to a KeySet and the configured
// OIDC issuer URL. Nil keys or empty issuer is a programmer error — the
// constructor panics rather than producing tokens with empty iss claims.
func NewIDTokenGenerator(keys *domain.KeySet, issuer string) *IDTokenGenerator {
	if keys == nil {
		panic("NewIDTokenGenerator: keys must not be nil")
	}
	if issuer == "" {
		panic("NewIDTokenGenerator: issuer must not be empty")
	}
	return &IDTokenGenerator{keys: keys, issuer: issuer}
}

// Generate builds an IDClaims value from req and signs it with the active
// signing key. The kid header on the issued token matches Current() — the
// same key the access-token generator is using right now, so a verifier
// that successfully resolved the access-token kid will also resolve this one.
func (g *IDTokenGenerator) Generate(_ context.Context, req IDTokenIssuance) (string, error) {
	current := g.keys.Current()
	if current == nil {
		return "", fmt.Errorf("issuing ID token: KeySet has no current key")
	}
	claims := &jwtutil.IDClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    g.issuer,
			Subject:   req.Subject,
			Audience:  jwt.ClaimStrings{req.Audience},
			IssuedAt:  jwt.NewNumericDate(req.IssuedAt),
			ExpiresAt: jwt.NewNumericDate(req.ExpiresAt),
		},
		Nonce:           req.Nonce,
		AtHash:          req.AtHash,
		AMR:             append([]string(nil), req.AMR...),
		Email:           req.Email,
		EmailVerified:   req.EmailVerified,
		Name:            req.Name,
		ActiveAccountID: req.ActiveAccountID,
		PlanIDs:         append([]string(nil), req.PlanIDs...),
		Entitlements:    toJWTEntitlements(req.Entitlements),
	}
	if !req.AuthTime.IsZero() {
		claims.AuthTime = req.AuthTime.Unix()
	}
	if !req.UpdatedAt.IsZero() {
		claims.UpdatedAt = req.UpdatedAt.Unix()
	}
	return jwtutil.SignIDToken(claims, current.Private, current.KID)
}

// toJWTEntitlements projects the auth-server domain map onto the
// jwtutil map that goes on the wire. nil in, nil out — so a caller
// passing an empty / unresolved entitlements field keeps the claim
// out of the serialized token via jwtutil.IDClaims' omitempty tag.
func toJWTEntitlements(in map[string]domain.EntitlementClaim) map[string]jwtutil.EntitlementClaim {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]jwtutil.EntitlementClaim, len(in))
	for code, ent := range in {
		out[code] = jwtutil.EntitlementClaim{
			Status:             ent.Status,
			PlanCode:           ent.PlanCode,
			Tier:               ent.Tier,
			TrialEndsAt:        ent.TrialEndsAt,
			AccountID:          ent.AccountID,
			SeatID:             ent.SeatID,
			Bundles:            append([]string(nil), ent.Bundles...),
			LagoSubscriptionID: ent.LagoSubscriptionID,
		}
	}
	return out
}
