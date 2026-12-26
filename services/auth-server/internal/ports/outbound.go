// Package ports defines the inbound and outbound port interfaces for the auth-server.
// Outbound repository interfaces (ClientRepository, TokenRepository) live in the domain
// package per the hexagonal architecture rule: domain has no outward dependencies.
// Service-to-service outbound ports live here.
package ports

import (
	"context"
	"crypto/rsa"

	"github.com/ocrosby/identity-platform-go/services/auth-server/internal/domain"
)

// ClientAuthenticator is the outbound port for authenticating an OAuth2 client.
//
// It combines credential validation and metadata retrieval in one call so that
// implementations can delegate both to client-registry-service over HTTP without
// exposing the client secret over the wire. The in-memory implementation wraps
// domain.ClientRepository and performs the comparison locally.
type ClientAuthenticator interface {
	// Authenticate validates the client credentials and returns the client's metadata.
	// Returns apperrors.ErrCodeUnauthorized if the credentials are invalid or the client
	// does not exist. Returns apperrors.ErrCodeInternal on infrastructure failure.
	Authenticate(ctx context.Context, clientID, clientSecret string) (*domain.Client, error)
}

// ClientLookup is the outbound port for fetching client metadata without
// presenting a credential. /oauth/authorize uses it because the user-agent
// holds no secret at that stage; the handler still needs RedirectURIs and
// Scopes to validate the request before storing a LoginChallenge.
//
// Returns apperrors.ErrCodeNotFound when the client does not exist;
// apperrors.ErrCodeInternal on infrastructure failure.
type ClientLookup interface {
	Lookup(ctx context.Context, clientID string) (*domain.Client, error)
}

// UserAuthenticator is the outbound port for verifying end-user credentials against
// the identity-service. It is used by the authorization_code grant to authenticate
// the resource owner before issuing an authorization code.
type UserAuthenticator interface {
	// VerifyCredentials checks the user's email and password.
	// Returns the user's ID on success.
	// Returns apperrors.ErrCodeUnauthorized if the credentials are invalid.
	// Returns apperrors.ErrCodeInternal on infrastructure failure.
	VerifyCredentials(ctx context.Context, email, password string) (userID string, err error)
}

// SubjectPermissionsFetcher retrieves the resolved RBAC permissions for a subject
// from the authorization-policy-service at token issuance time.
// When nil, tokens are issued without roles/permissions claims.
type SubjectPermissionsFetcher interface {
	GetSubjectPermissions(ctx context.Context, subjectID string) (roles []string, permissions []string, err error)
}

// UserClaims is the auth-server-side projection of identity-service's user
// claims response. Field shape mirrors OIDC Core §5.1 standard claim names;
// auth-server selects which fields to copy into the issued ID token (and
// the /userinfo response) based on the access token's scope set.
type UserClaims struct {
	Subject       string
	Email         string
	EmailVerified bool
	Name          string
	UpdatedAt     int64 // Unix seconds
}

// UserClaimsFetcher is the outbound port for retrieving the identity claims
// auth-server's ID-token issuer and /userinfo endpoint use to populate
// profile and email information. Backed by identity-service's
// GET /users/{id}/claims projection (ADR-0010).
//
// When the auth-server is run without AUTH_IDENTITY_SERVICE_URL the
// implementation is nil — issuance falls back to omitting profile claims,
// and /userinfo returns the platform's minimum (sub only).
type UserClaimsFetcher interface {
	GetUserClaims(ctx context.Context, subjectID string) (*UserClaims, error)
}

// ActiveAccountFetcher is the outbound port for resolving the
// entitlements-service account a user has currently selected as their
// working context (Epic 7 / E7-S3c). Backed by identity-service's
// GET /users/{id}/active-account (E7-S3a).
//
// Empty accountID (nil error) is the "user has never chosen" signal —
// the caller passes it through to omitempty at claim-construction time.
// A non-nil error is a fetch failure (identity-service unreachable,
// non-2xx status, etc.); the caller logs and issues the token without
// the claim, mirroring the UserClaimsFetcher non-fatal fallback so an
// identity-service outage never takes down token issuance.
//
// When the auth-server is run without AUTH_IDENTITY_SERVICE_URL the
// implementation is nil — every strategy behaves as if the user had
// never selected an active account.
type ActiveAccountFetcher interface {
	GetActiveAccount(ctx context.Context, userID string) (accountID string, err error)
}

// UserPlansFetcher is the outbound port for resolving the identity-
// platform plan ids active on the user's currently-selected account
// (Epic 8 / E8-S4). Backed by entitlements-service's
// GET /users/{id}/seats — the adapter filters the returned seat list
// down to the seat whose account_id matches activeAccountID and
// returns the plan ids on that seat.
//
// Empty slice (nil error) is the "no plan on this account" signal —
// the caller passes it through to omitempty at claim-construction time
// and the claim is dropped from the issued token. A non-nil error is a
// fetch failure; the caller logs and issues the token without the
// claim, matching the ActiveAccountFetcher non-fatal fallback so an
// entitlements-service outage never takes down token issuance.
//
// When auth-server is run without AUTH_ENTITLEMENTS_SERVICE_URL the
// implementation is nil — every strategy behaves as if entitlements-
// service were unwired and omits the claim.
//
// activeAccountID may be empty: a user who has never selected an
// account has no plan context, so an empty activeAccountID short-
// circuits to an empty slice without hitting entitlements-service.
type UserPlansFetcher interface {
	GetUserPlans(ctx context.Context, userID, activeAccountID string) (planIDs []string, err error)
}

// UserEntitlementsFetcher is the outbound port for resolving the
// per-(user × app) entitlement projection auth-server stamps into the
// id_token's `entitlements` claim per identity-platform-go ADR-0028
// Decision 2 (hybrid check location — coarse state in claims, quota-
// bound checks live). Backed by entitlements-service's
// GET /users/{user_id}/entitlements.
//
// Return shape: a map keyed by application code (e.g. "aurora") so
// resource servers decode one lookup, not a scan. Empty map (nil
// error) is the "no entitlements" signal — the caller passes it
// through to omitempty at claim construction and the claim is
// dropped from the issued token. A non-nil error is a fetch failure;
// the caller logs and issues the token without the claim, matching
// UserPlansFetcher's non-fatal fallback so an entitlements-service
// outage never takes down token issuance.
//
// When auth-server is run without AUTH_ENTITLEMENTS_SERVICE_URL the
// implementation is nil — every strategy behaves as if entitlements-
// service were unwired and omits the claim.
type UserEntitlementsFetcher interface {
	GetUserEntitlements(ctx context.Context, userID string) (map[string]domain.EntitlementClaim, error)
}

// ClientJWKSFetcher is the outbound port for resolving an RFC 7523
// client-assertion signing key (ADR-0023). Unlike this platform's own
// JWKS (one document, fixed at process startup — see
// example-resource-service's jwks.Fetcher), the caller supplies a
// different jwksURI per lookup, since each client registers its own key
// endpoint. Implementations cache per-URI to avoid a network round trip
// on every token request.
type ClientJWKSFetcher interface {
	// FetchKey returns the RSA public key identified by kid at jwksURI.
	// Returns an error if the document cannot be fetched/parsed or kid is
	// not present in it.
	FetchKey(ctx context.Context, jwksURI, kid string) (*rsa.PublicKey, error)
}
