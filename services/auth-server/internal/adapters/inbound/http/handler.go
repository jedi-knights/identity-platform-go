package http

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jedi-knights/go-platform/apperrors"
	"github.com/jedi-knights/go-platform/audit"

	"github.com/jedi-knights/go-logging/pkg/logging"

	"github.com/jedi-knights/go-platform/httputil"

	"github.com/ocrosby/identity-platform-go/services/auth-server/internal/application"
	"github.com/ocrosby/identity-platform-go/services/auth-server/internal/domain"
	"github.com/ocrosby/identity-platform-go/services/auth-server/internal/ports"
)

// AuthorizeConfig bundles the dependencies the /oauth/authorize and
// /internal/issue-code endpoints need. Passing nil to NewHandler preserves
// the original stub (501 Not Implemented for /oauth/authorize, 404 for
// /internal/issue-code) so tests that exercise other endpoints do not have
// to wire the authorize subsystem.
//
// IDGenerator is optional; when nil it defaults to 32 bytes of CSPRNG entropy
// hex-encoded (64 chars). Tests can inject a deterministic generator.
//
// AuthCodeIssuer and IssueCodeBearer are required to serve /internal/issue-code.
// IssueCodeBearer is the shared service token presented by login-ui; comparison
// is constant-time. When IssueCodeBearer is empty, /internal/issue-code returns
// 404 even if AuthCodeIssuer is wired — a missing token means the operator has
// not opted into the endpoint.
type AuthorizeConfig struct {
	ClientLookup    ports.ClientLookup
	ChallengeRepo   domain.LoginChallengeRepository
	LoginUIURL      string
	ChallengeTTL    time.Duration
	IDGenerator     func() (string, error)
	AuthCodeIssuer  ports.AuthorizationCodeIssuer
	IssueCodeBearer string
	// Issuer is echoed as `iss` on every authorization response (RFC 9207
	// §2), so a client talking to more than one AS can detect a mix-up
	// attack. Empty means the response omits `iss` entirely.
	Issuer string
	// PARRepo and PARTTL back POST /oauth/par (RFC 9126, ADR-0021) and
	// /oauth/authorize's request_uri parameter. Nil PARRepo makes
	// PushAuthorize behave like the rest of this config being nil (501).
	PARRepo domain.PushedAuthorizationRequestRepository
	PARTTL  time.Duration
}

// Handler holds all HTTP handler dependencies.
type Handler struct {
	issuer       ports.TokenIssuer
	introspector ports.TokenIntrospector
	revoker      ports.TokenRevoker
	clientAuth   ports.ClientAuthenticator
	logger       logging.Logger
	// introspectionSecret is a pre-shared secret for the /oauth/introspect endpoint.
	// When non-empty, callers must supply Authorization: Bearer <secret>.
	// When empty, callers must authenticate with client credentials.
	introspectionSecret string
	rateLimiter         *fixedWindowLimiter
	authorize           *AuthorizeConfig
	dpopValidator       *application.DPoPValidator

	// auditEmitter is consulted on introspection and revocation per ADR-0018.
	// Defaults to a no-op so tests and callers that pre-date the audit feature
	// keep working. Wire a real emitter via [Handler.WithAudit] at the
	// composition root.
	auditEmitter audit.Emitter
	auditService string
}

func NewHandler(
	issuer ports.TokenIssuer,
	introspector ports.TokenIntrospector,
	revoker ports.TokenRevoker,
	clientAuth ports.ClientAuthenticator,
	logger logging.Logger,
	introspectionSecret string,
	authorize *AuthorizeConfig,
	dpopValidator *application.DPoPValidator,
) *Handler {
	return &Handler{
		issuer:              issuer,
		introspector:        introspector,
		revoker:             revoker,
		clientAuth:          clientAuth,
		logger:              logger,
		introspectionSecret: introspectionSecret,
		rateLimiter:         newFixedWindowLimiter(20, time.Minute),
		authorize:           authorize,
		dpopValidator:       dpopValidator,
		auditEmitter:        audit.New(audit.NoopSink{}),
		auditService:        "auth-server",
	}
}

// WithRateLimit replaces the handler's default per-IP rate limiter
// (20 requests/minute, fixed window) with one tuned to maxReqs per
// window. Used at the composition root to make the limit configurable
// via AUTH_TOKEN_RATE_LIMIT_PER_MINUTE rather than baked in.
//
// maxReqs <= 0 is treated as "keep the default" — the operator can
// leave the env var at 0 to retain the pre-change posture. The
// limiter is per-IP and covers every endpoint that currently calls
// h.rateLimiter.Allow (/oauth/token, /oauth/authorize, /oauth/introspect
// per RFC 6819 §4.3.2).
//
// Returns the receiver to allow chained construction.
func (h *Handler) WithRateLimit(maxReqs int, window time.Duration) *Handler {
	if maxReqs > 0 && window > 0 {
		h.rateLimiter = newFixedWindowLimiter(maxReqs, window)
	}
	return h
}

// WithAudit configures the handler's audit emitter and service name.
// Returns the receiver to allow chained construction at the composition
// root. emitter must be non-nil. service is used as Event.Service on every
// emitted token_introspected and token_revoked event.
//
// Per ADR-0019, introspect and revoke are billable / accounting-relevant
// operations: an emit failure is surfaced to the caller and degrades to
// the same safe behaviour each handler already implements when its
// downstream call fails (introspect → {"active": false} per RFC 7662 §2.2;
// revoke → 500). Both behaviours preserve token-confidentiality semantics.
func (h *Handler) WithAudit(emitter audit.Emitter, service string) *Handler {
	if emitter == nil {
		panic("http: WithAudit called with nil emitter")
	}
	h.auditEmitter = emitter
	if service != "" {
		h.auditService = service
	}
	return h
}

// introspectionSecretActor is the sentinel actor identifier used when the
// introspection endpoint authenticates with the pre-shared secret rather
// than client credentials. Stable so downstream consumers can recognise
// the introspection-service principal in audit aggregates.
const introspectionSecretActor = "introspection-service"

// oauthErrorCode is an RFC 6749 §5.2 error code sent in the "error" field.
// A named type prevents silent transposition with the description parameter.
type oauthErrorCode string

// unsupportedTokenType is the RFC 7009 §2.2 error code for token types the server
// cannot revoke. Declared here so writeOAuthError callers use the typed constant
// rather than a bare string, preventing silent transposition.
const unsupportedTokenType oauthErrorCode = "unsupported_token_type"

// invalidTarget is RFC 8707 §2 / RFC 8693 §2.2.2's error code for a resource
// indicator that is malformed, unrecognised by this deployment, or outside
// the set a prior grant already authorized (ADR-0030).
const invalidTarget oauthErrorCode = "invalid_target"

// writeOAuthError writes an RFC 6749-compliant JSON error response.
// Sets both Cache-Control: no-store and Pragma: no-cache per RFC 6749 §5.1.
func writeOAuthError(w http.ResponseWriter, logger logging.Logger, code oauthErrorCode, description string, httpStatus int) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(httpStatus)
	if err := json.NewEncoder(w).Encode(map[string]string{
		"error":             string(code),
		"error_description": description,
	}); err != nil {
		logger.Error("failed to encode oauth error", "error", err)
	}
}

// Token handles POST /oauth/token.
//
// @Summary      Issue access token
// @Description  Issues an OAuth2 access token using the specified grant type (RFC 6749)
// @Tags         oauth
// @Accept       application/x-www-form-urlencoded
// @Produce      json
// @Param        grant_type    formData  string  true  "OAuth2 grant type"
// @Param        client_id     formData  string  true  "Client identifier"
// @Param        client_secret formData  string  true  "Client secret"
// @Param        scope         formData  string  false "Space-delimited list of scopes"
// @Param        code          formData  string  false "Authorization code"
// @Param        code_verifier formData  string  false "PKCE code verifier"
// @Param        redirect_uri  formData  string  false "Redirect URI"
// @Success      200  {object}  domain.GrantResponse
// @Failure      400  {object}  httputil.ErrorResponse
// @Router       /oauth/token [post]
func (h *Handler) Token(w http.ResponseWriter, r *http.Request) {
	// Per RFC 6819 §4.3.2: rate-limit by client IP to slow brute-force attacks.
	if !h.rateLimiter.Allow(clientIP(r)) {
		// RFC 6585 §4: include Retry-After on 429 responses.
		w.Header().Set("Retry-After", "60")
		writeOAuthError(w, h.logger, "server_error", "too many requests", http.StatusTooManyRequests)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, h.logger, "invalid_request", "invalid form data", http.StatusBadRequest)
		return
	}

	req, ok := parseGrantRequest(w, r, h.logger)
	if !ok {
		return
	}

	// RFC 9449 (ADR-0025): grant-agnostic, so this runs once here rather
	// than inside each GrantStrategy. Absent header — unchanged Bearer
	// behavior; present-but-invalid — reject the whole request.
	if dpopHeader := r.Header.Get("DPoP"); dpopHeader != "" {
		jkt, err := h.dpopValidator.Validate(r.Context(), dpopHeader, http.MethodPost, requestURL(r))
		if err != nil {
			writeOAuthError(w, h.logger, "invalid_dpop_proof", err.Error(), http.StatusBadRequest)
			return
		}
		req.DPoPJKT = jkt
	}

	resp, err := h.issuer.IssueToken(r.Context(), req)
	if err != nil {
		h.logger.Error("token issuance failed", "error", err.Error())
		writeTokenError(w, h.logger, err)
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	httputil.WriteJSON(w, http.StatusOK, resp)
}

// parseGrantRequest extracts and validates the OAuth2 token request fields.
// Checks Authorization: Basic first per RFC 6749 §2.3.1, then falls back to
// form body parameters. Writes an RFC 6749 §5.2 invalid_request error and
// returns false if any required field is missing.
func parseGrantRequest(w http.ResponseWriter, r *http.Request, logger logging.Logger) (domain.GrantRequest, bool) {
	grantType := domain.GrantType(r.FormValue("grant_type"))
	if grantType == "" {
		writeOAuthError(w, logger, "invalid_request", "grant_type is required", http.StatusBadRequest)
		return domain.GrantRequest{}, false
	}
	clientID, clientSecret, ok := readGrantClientCredentials(w, r, logger, grantType)
	if !ok {
		return domain.GrantRequest{}, false
	}

	var scopes []string
	if scopeStr := r.FormValue("scope"); scopeStr != "" {
		scopes = strings.Fields(scopeStr)
	}

	// RFC 9396 §2 — authorization_details is an optional form parameter
	// (JSON array). Reject only when supplied and malformed so the
	// existing flows (no parameter) keep working unchanged.
	authzDetails, parseErr := domain.ParseAuthorizationDetails(r.FormValue("authorization_details"))
	if parseErr != nil {
		writeOAuthError(w, logger, "invalid_authorization_details", parseErr.Error(), http.StatusBadRequest)
		return domain.GrantRequest{}, false
	}

	// RFC 8707 §2 (ADR-0030) — `resource` is an optional, repeatable
	// parameter. Only syntax is checked here; whether this deployment
	// honours the named resource is an application-layer decision, since
	// the allow-list is configuration.
	resources, resErr := domain.ParseResourceIndicators(r.Form["resource"])
	if resErr != nil {
		writeOAuthError(w, logger, invalidTarget, resErr.Error(), http.StatusBadRequest)
		return domain.GrantRequest{}, false
	}

	// RFC 7522 §3 (ADR-0026) — assertion is base64url-encoded on the wire.
	// Reject only when supplied and malformed, same pattern as
	// authorization_details above.
	samlAssertion, ok := decodeSAMLAssertion(w, r, logger)
	if !ok {
		return domain.GrantRequest{}, false
	}

	return domain.GrantRequest{
		GrantType:    grantType,
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Scopes:       scopes,
		Code:         r.FormValue("code"),
		CodeVerifier: r.FormValue("code_verifier"),
		RedirectURI:  r.FormValue("redirect_uri"),
		// RFC 6749 §6 — the refresh token presented by the client. Only
		// consumed by RefreshTokenStrategy; empty for every other grant
		// type by virtue of the wire being empty.
		RefreshToken: r.FormValue("refresh_token"),
		// RFC 8693 §2.1 fields. Populated for every request but only
		// consumed by the token-exchange strategy — empty for every
		// other grant type by virtue of the wire being empty.
		SubjectToken:         r.FormValue("subject_token"),
		SubjectTokenType:     r.FormValue("subject_token_type"),
		ActorToken:           r.FormValue("actor_token"),
		ActorTokenType:       r.FormValue("actor_token_type"),
		RequestedTokenType:   r.FormValue("requested_token_type"),
		Audience:             parseExchangeAudience(r),
		AuthorizationDetails: authzDetails,
		Resources:            resources,
		// RFC 8628 §3.4 — the device_code form parameter, populated for
		// every request but only consumed by DeviceCodeStrategy.
		DeviceCode: r.FormValue("device_code"),
		// RFC 7523 §2.2 — populated for every request but only consumed
		// by strategies that support assertion-based client
		// authentication; empty for every other request by virtue of
		// the wire being empty.
		ClientAssertion:     r.FormValue("client_assertion"),
		ClientAssertionType: r.FormValue("client_assertion_type"),
		SAMLAssertion:       samlAssertion,
	}, true
}

// decodeSAMLAssertion base64url-decodes the assertion form parameter per
// RFC 7522 §3. Absent parameter decodes to "" successfully — only a
// present-but-malformed value is rejected, matching how
// domain.ParseAuthorizationDetails treats an absent parameter.
func decodeSAMLAssertion(w http.ResponseWriter, r *http.Request, logger logging.Logger) (string, bool) {
	raw := r.FormValue("assertion")
	if raw == "" {
		return "", true
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		writeOAuthError(w, logger, "invalid_request", "assertion is not valid base64url", http.StatusBadRequest)
		return "", false
	}
	return string(decoded), true
}

// readGrantClientCredentials extracts the OAuth client credentials,
// preferring HTTP Basic Auth per RFC 6749 §2.3.1 and falling back to
// form-body parameters. Returns (clientID, clientSecret, true) on
// success; writes an RFC 6749 §5.2 error and returns ok=false otherwise.
// Token-exchange (ADR-0016) and device_code (ADR-0022) tolerate a missing
// secret per the public-client carve-out — device flow clients (CLIs, IoT)
// are frequently public; a request presenting a well-formed RFC 7523
// JWT-bearer assertion (ADR-0023) tolerates it too. client_id remains
// required in every case; every other grant type requires the secret too.
func readGrantClientCredentials(w http.ResponseWriter, r *http.Request, logger logging.Logger, grantType domain.GrantType) (string, string, bool) {
	clientID, clientSecret, ok := r.BasicAuth()
	if !ok {
		clientID = r.FormValue("client_id")
		clientSecret = r.FormValue("client_secret")
	}
	if clientID == "" {
		writeOAuthError(w, logger, "invalid_request", "client_id is required", http.StatusBadRequest)
		return "", "", false
	}
	if clientSecret == "" && grantType != domain.GrantTypeTokenExchange && grantType != domain.GrantTypeDeviceCode && !hasJWTBearerAssertion(r) {
		writeOAuthError(w, logger, "invalid_request", "client_secret is required", http.StatusBadRequest)
		return "", "", false
	}
	return clientID, clientSecret, true
}

// hasJWTBearerAssertion reports whether the request presents a
// client_assertion of exactly the RFC 7523 jwt-bearer type. Any other
// client_assertion_type value (or a missing assertion) does not waive
// the client_secret requirement.
func hasJWTBearerAssertion(r *http.Request) bool {
	return r.FormValue("client_assertion_type") == domain.ClientAssertionTypeJWTBearer && r.FormValue("client_assertion") != ""
}

// parseExchangeAudience extracts the optional RFC 8693 "audience"
// form parameter. The spec allows multiple values (one per
// resource server); we accept either repeated audience= entries or
// a single space-delimited string for convenience.
func parseExchangeAudience(r *http.Request) []string {
	values := r.Form["audience"]
	if len(values) == 0 {
		return nil
	}
	if len(values) == 1 {
		return strings.Fields(values[0])
	}
	return append([]string(nil), values...)
}

// writeSentinelTokenError handles the application-layer sentinel errors
// (ADR-0009, ADR-0022) that map to a specific OAuth2 error code rather than
// falling through to the generic apperrors-based mapping. Returns true when
// it wrote a response. Extracted from writeTokenError to keep both
// functions' cyclomatic complexity within bounds.
func writeSentinelTokenError(w http.ResponseWriter, logger logging.Logger, err error) bool {
	// RFC 8707 §2 — checked before the generic ErrInvalidGrant branch:
	// a resolver rejection is about the requested target, not the grant,
	// and flattening it to invalid_grant would tell the client to re-auth
	// when the fix is to ask for a different resource.
	if errors.Is(err, domain.ErrInvalidTarget) {
		writeOAuthError(w, logger, invalidTarget, err.Error(), http.StatusBadRequest)
		return true
	}
	if errors.Is(err, application.ErrUnsupportedGrantType) {
		writeOAuthError(w, logger, "unsupported_grant_type", "grant type not supported", http.StatusBadRequest)
		return true
	}
	if errors.Is(err, application.ErrInvalidRequest) {
		writeOAuthError(w, logger, "invalid_request", err.Error(), http.StatusBadRequest)
		return true
	}
	// *DevicePollError must be checked via errors.As before the generic
	// ErrInvalidGrant branch below — it wraps ErrInvalidGrant (so
	// errors.Is would also match there), but RFC 8628 §3.5's specific
	// codes (authorization_pending / access_denied / expired_token) must
	// reach the client verbatim; the generic branch would flatten them
	// all to "invalid_grant" and break the client's poll/stop decision.
	var pollErr *application.DevicePollError
	if errors.As(err, &pollErr) {
		writeOAuthError(w, logger, oauthErrorCode(pollErr.Code), "", http.StatusBadRequest)
		return true
	}
	if errors.Is(err, application.ErrInvalidGrant) {
		writeOAuthError(w, logger, "invalid_grant", err.Error(), http.StatusBadRequest)
		return true
	}
	if errors.Is(err, application.ErrUnauthorizedClient) {
		writeOAuthError(w, logger, "unauthorized_client", err.Error(), http.StatusBadRequest)
		return true
	}
	return false
}

// writeTokenError maps an application error to an RFC 6749-compliant OAuth2 error response.
// Order matters: more-specific sentinels (ADR-0009) are checked before the
// apperrors fallbacks so a sentinel-wrapped Unauthorized is not silently
// remapped by the IsUnauthorized branch.
func writeTokenError(w http.ResponseWriter, logger logging.Logger, err error) {
	if writeSentinelTokenError(w, logger, err) {
		return
	}
	if apperrors.IsUnauthorized(err) {
		// RFC 6749 §5.2 requires WWW-Authenticate on 401 responses.
		w.Header().Set("WWW-Authenticate", `Basic realm="auth-server"`)
		writeOAuthError(w, logger, "invalid_client", "client authentication failed", http.StatusUnauthorized)
		return
	}
	if apperrors.IsForbidden(err) {
		// RFC 6749 §5.2: invalid_scope must use HTTP 400, not 403.
		writeOAuthError(w, logger, "invalid_scope", "requested scope not permitted", http.StatusBadRequest)
		return
	}
	writeOAuthError(w, logger, "server_error", "internal server error", http.StatusInternalServerError)
}

// Authorize handles GET /oauth/authorize per ADR-0011.
//
// The handler validates the request parameters, looks up the client,
// validates the redirect_uri exact-match and scope subset, persists a
// short-lived LoginChallenge, and 302-redirects the user-agent to login-ui
// with only the opaque challenge ID. The full set of authorize parameters
// stays server-side.
//
// Error-routing follows RFC 6749 §3.1.2.4 and §4.1.2.1:
//   - bad client_id or redirect_uri → render the error, do NOT redirect to
//     the (untrusted) request URI.
//   - other parameter errors after client/redirect_uri have been validated
//     → 302 back to the client with ?error=&state=.
//
// @Summary      Authorization endpoint
// @Description  Starts an OAuth 2.1 + OIDC authorize flow (ADR-0011)
// @Tags         oauth
// @Produce      html
// @Success      302  "Redirect to login-ui sign-in page"
// @Router       /oauth/authorize [get]
func (h *Handler) Authorize(w http.ResponseWriter, r *http.Request) {
	if h.authorize == nil {
		http.Error(w, "not yet implemented", http.StatusNotImplemented)
		return
	}
	q := r.URL.Query()
	if requestURI := q.Get("request_uri"); requestURI != "" {
		h.authorizeFromPushedRequest(w, r, requestURI, q.Get("client_id"))
		return
	}
	req := parseAuthorizeRequest(r)
	if req.ClientID == "" {
		writeOAuthError(w, h.logger, "invalid_request", "client_id is required", http.StatusBadRequest)
		return
	}
	h.validateAndPersistChallenge(w, r, req)
}

// authorizeFromPushedRequest handles /oauth/authorize?request_uri=...
// (RFC 9126 §4). client_id is required alongside request_uri and must
// match the client_id the request was pushed under — the anti-injection
// binding that stops one client's authorization request from being
// redeemable by presenting another client's request_uri. Both failure
// cases render directly rather than redirecting: there is no validated
// redirect_uri to redirect to yet.
func (h *Handler) authorizeFromPushedRequest(w http.ResponseWriter, r *http.Request, requestURI, clientID string) {
	if clientID == "" {
		writeOAuthError(w, h.logger, "invalid_request", "client_id is required alongside request_uri", http.StatusBadRequest)
		return
	}
	par, err := h.authorize.PARRepo.Consume(r.Context(), requestURI)
	if err != nil {
		writeOAuthError(w, h.logger, "invalid_request", "unknown or expired request_uri", http.StatusBadRequest)
		return
	}
	if par.ClientID != clientID {
		writeOAuthError(w, h.logger, "invalid_request", "client_id does not match the pushed request", http.StatusBadRequest)
		return
	}
	h.validateAndPersistChallenge(w, r, authorizeRequestFromPAR(par))
}

// validateAndPersistChallenge runs the parameter validation and
// LoginChallenge persistence shared by both entry points into the
// authorize flow — a direct query-string request and a consumed pushed
// request — so there is exactly one implementation of "turn a validated
// authorizeRequest into a LoginChallenge and redirect to login-ui"
// regardless of how the request arrived.
func (h *Handler) validateAndPersistChallenge(w http.ResponseWriter, r *http.Request, req authorizeRequest) {
	client, err := h.authorize.ClientLookup.Lookup(r.Context(), req.ClientID)
	if err != nil {
		writeOAuthError(w, h.logger, "invalid_request", "unknown client", http.StatusBadRequest)
		return
	}
	if !redirectURIMatches(client.RedirectURIs, req.RedirectURI) {
		writeOAuthError(w, h.logger, "invalid_request", "redirect_uri not registered for client", http.StatusBadRequest)
		return
	}
	if code, desc := validateAuthorizeParams(req, client); code != "" {
		redirectAuthorizeError(w, r, req.RedirectURI, req.State, code, desc, h.authorize.Issuer)
		return
	}
	details, err := domain.ParseAuthorizationDetails(req.AuthorizationDetails)
	if err != nil {
		// RFC 9396 §5 — when the authorization_details parameter is
		// malformed, the AS returns invalid_authorization_details via
		// the same error channel as the other authorize-time errors,
		// i.e. a redirect back to the client.
		redirectAuthorizeError(w, r, req.RedirectURI, req.State, "invalid_authorization_details", err.Error(), h.authorize.Issuer)
		return
	}
	resources, err := domain.ParseResourceIndicators(req.Resources)
	if err != nil {
		// RFC 8707 §2 (ADR-0030) — a malformed resource is reported via
		// the same redirect-based channel as the other authorize-time
		// parameter errors.
		redirectAuthorizeError(w, r, req.RedirectURI, req.State, string(invalidTarget), err.Error(), h.authorize.Issuer)
		return
	}
	h.persistChallengeAndRedirect(w, r, req, details, resources)
}

// IssueCode handles POST /internal/issue-code per ADR-0011.
//
// login-ui calls this endpoint after the user has authenticated and approved
// the consent screen. auth-server atomically Consumes the LoginChallenge,
// validates that the granted-scope set is a subset of the request scopes,
// mints an authorization code, and returns it alongside the redirect_uri
// and state copied straight from the challenge. login-ui then 302s the
// user-agent to <redirect_uri>?code=<code>&state=<state>.
//
// Authentication is a shared service bearer token (constant-time compare);
// this is NOT a user-facing endpoint and is not advertised in RFC 8414
// metadata. When AuthorizeConfig is nil or IssueCodeBearer is empty the
// route returns 404 — operators that have not opted into login-ui get no
// hint that the endpoint exists.
func (h *Handler) IssueCode(w http.ResponseWriter, r *http.Request) {
	if !h.issueCodeEnabled() {
		http.NotFound(w, r)
		return
	}
	if !h.verifyServiceBearer(r) {
		writeOAuthError(w, h.logger, "invalid_client", "service authentication failed", http.StatusUnauthorized)
		return
	}
	body, ok := decodeIssueCodeBody(w, r, h.logger)
	if !ok {
		return
	}
	challenge, err := h.authorize.ChallengeRepo.Consume(r.Context(), body.LoginChallenge)
	if err != nil {
		writeOAuthError(w, h.logger, "invalid_request", "unknown or expired login_challenge", http.StatusBadRequest)
		return
	}
	if !scopesAreSubset(body.ConsentGranted, challenge.Scopes) {
		writeOAuthError(w, h.logger, "invalid_request", "consent_granted exceeds requested scope", http.StatusBadRequest)
		return
	}
	h.mintAndRespond(w, r, challenge, body)
}

// issueCodeEnabled reports whether /internal/issue-code is wired. Three
// independent conditions guard the endpoint; collapsing them here keeps
// IssueCode's cyclomatic complexity within the project's cap of 7.
func (h *Handler) issueCodeEnabled() bool {
	return h.authorize != nil && h.authorize.IssueCodeBearer != "" && h.authorize.AuthCodeIssuer != nil
}

// decodeIssueCodeBody reads the JSON body, enforces the request size cap,
// and verifies the required fields. Writes the error response and returns
// false on any failure.
func decodeIssueCodeBody(w http.ResponseWriter, r *http.Request, logger logging.Logger) (issueCodeRequest, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var body issueCodeRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeOAuthError(w, logger, "invalid_request", "malformed json", http.StatusBadRequest)
		return body, false
	}
	if body.LoginChallenge == "" || body.SessionID == "" {
		writeOAuthError(w, logger, "invalid_request", "login_challenge and session_id are required", http.StatusBadRequest)
		return body, false
	}
	return body, true
}

// issueCodeRequest is the JSON body shape of /internal/issue-code per ADR-0011.
// session_id is currently treated as the subject ID until SessionStore lands
// in a follow-up commit.
type issueCodeRequest struct {
	LoginChallenge string   `json:"login_challenge"`
	SessionID      string   `json:"session_id"`
	ConsentGranted []string `json:"consent_granted"`
}

type issueCodeResponse struct {
	Code        string `json:"code"`
	RedirectURI string `json:"redirect_uri"`
	State       string `json:"state"`
	// Issuer becomes the `iss` query parameter on login-ui's redirect back
	// to the relying party (RFC 9207 §2). Empty when AuthorizeConfig.Issuer
	// is unset.
	Issuer string `json:"iss,omitempty"`
}

func (h *Handler) verifyServiceBearer(r *http.Request) bool {
	const prefix = "Bearer "
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, prefix) {
		return false
	}
	presented := auth[len(prefix):]
	expected := h.authorize.IssueCodeBearer
	if len(presented) != len(expected) {
		// Constant-time compare requires equal-length inputs; bail before
		// invoking subtle to avoid the length-leak side channel.
		return false
	}
	return subtle.ConstantTimeCompare([]byte(presented), []byte(expected)) == 1
}

// mintAndRespond runs the AuthorizationCodeIssuer.Issue call and writes the
// response. Extracted from IssueCode to keep the cyclomatic complexity within
// bounds.
func (h *Handler) mintAndRespond(w http.ResponseWriter, r *http.Request, challenge *domain.LoginChallenge, body issueCodeRequest) {
	scopes := body.ConsentGranted
	if len(scopes) == 0 {
		scopes = challenge.Scopes
	}
	req := ports.IssueCodeRequest{
		ClientID:            challenge.ClientID,
		Subject:             body.SessionID,
		RedirectURI:         challenge.RedirectURI,
		Scopes:              scopes,
		CodeChallenge:       challenge.CodeChallenge,
		CodeChallengeMethod: challenge.CodeChallengeMethod,
		Nonce:               challenge.Nonce,
		// ADR-0030: the RFC 8707 resources captured at /oauth/authorize
		// follow the challenge into the code, so redemption can narrow
		// within them and never past them.
		Resources: challenge.Resources,
		// ADR-0017: the granted-details captured at /oauth/authorize
		// follow the challenge into the code. Today this is the
		// full request — no consent narrowing yet. When the consent
		// UI lands the narrowed subset will already be on the
		// challenge (login-ui will call Update before Consume), so
		// the field-name is the same and no signature change is
		// required at that point.
		AuthorizationDetails: challenge.AuthorizationDetails,
	}
	code, err := h.authorize.AuthCodeIssuer.Issue(r.Context(), req)
	if err != nil {
		h.logger.Error("issue-code: issuer failed", "error", err)
		writeOAuthError(w, h.logger, "server_error", "internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httputil.WriteJSON(w, http.StatusOK, issueCodeResponse{
		Code:        code,
		RedirectURI: challenge.RedirectURI,
		State:       challenge.State,
		Issuer:      h.authorize.Issuer,
	})
}

// authorizeRequest holds the parsed query-string of /oauth/authorize. Fields
// mirror RFC 6749 §4.1.1 and OIDC Core §3.1.2.1. Empty strings indicate the
// parameter was not present.
type authorizeRequest struct {
	ResponseType        string
	ClientID            string
	RedirectURI         string
	Scope               string
	State               string
	Nonce               string
	CodeChallenge       string
	CodeChallengeMethod string
	Prompt              string
	MaxAge              string
	// AcrValues is the RFC 9470 / OIDC §3.1.2.1 acr_values query
	// parameter (ADR-0024) — space-delimited, decomposed onto the
	// LoginChallenge in persistChallengeAndRedirect.
	AcrValues string
	// AuthorizationDetails is the raw RFC 9396 `authorization_details`
	// query parameter (a JSON-encoded array). Parsed and validated by
	// [domain.ParseAuthorizationDetails] in the Authorize handler before
	// it lands on the LoginChallenge.
	AuthorizationDetails string
	// Resources holds the raw, repeatable RFC 8707 `resource` parameter
	// values (ADR-0030). Unlike every other field here this one is a
	// slice, because RFC 8707 §2 permits the parameter more than once;
	// domain.ParseResourceIndicators validates it in the Authorize
	// handler before it lands on the LoginChallenge.
	Resources []string
}

func parseAuthorizeRequest(r *http.Request) authorizeRequest {
	q := r.URL.Query()
	return parseAuthorizeRequestFrom(q.Get, func(k string) []string { return q[k] })
}

// parsePARRequest reads the identical set of fields from a POST /oauth/par
// form body instead of a query string — RFC 9126 §2.1's request is "the
// same request parameters that... would [be] use[d] in an authorization
// request." Sharing parseAuthorizeRequestFrom means the field list exists
// in exactly one place regardless of transport.
func parsePARRequest(r *http.Request) authorizeRequest {
	return parseAuthorizeRequestFrom(r.FormValue, func(k string) []string { return r.Form[k] })
}

// parseAuthorizeRequestFrom reads the authorize parameter set from either a
// query string or a form body. It takes two accessors because RFC 8707's
// `resource` is the one repeatable parameter in the set — get covers the
// single-valued fields, getAll covers that one.
func parseAuthorizeRequestFrom(get func(string) string, getAll func(string) []string) authorizeRequest {
	return authorizeRequest{
		ResponseType:         get("response_type"),
		ClientID:             get("client_id"),
		RedirectURI:          get("redirect_uri"),
		Scope:                get("scope"),
		State:                get("state"),
		Nonce:                get("nonce"),
		CodeChallenge:        get("code_challenge"),
		CodeChallengeMethod:  get("code_challenge_method"),
		Prompt:               get("prompt"),
		MaxAge:               get("max_age"),
		AcrValues:            get("acr_values"),
		AuthorizationDetails: get("authorization_details"),
		Resources:            getAll("resource"),
	}
}

// authorizeRequestFromPAR rebuilds an authorizeRequest from a consumed
// PushedAuthorizationRequest (RFC 9126 §4) — the fields are the same set
// parseAuthorizeRequestFrom populates, just sourced from the store instead
// of the current request. AcrValues is not carried through PAR today —
// domain.PushedAuthorizationRequest predates ADR-0024 and has no field for
// it; a request pushed via POST /oauth/par simply arrives with an empty
// AcrValues, the same as any other request that omits the parameter.
func authorizeRequestFromPAR(par *domain.PushedAuthorizationRequest) authorizeRequest {
	return authorizeRequest{
		ResponseType:         par.ResponseType,
		ClientID:             par.ClientID,
		RedirectURI:          par.RedirectURI,
		Scope:                par.Scope,
		State:                par.State,
		Nonce:                par.Nonce,
		CodeChallenge:        par.CodeChallenge,
		CodeChallengeMethod:  par.CodeChallengeMethod,
		Prompt:               par.Prompt,
		MaxAge:               par.MaxAge,
		AuthorizationDetails: par.AuthorizationDetails,
		// RFC 8707 resource indicators survive the PAR round trip as a
		// space-joined string (ADR-0030). Space is not legal in a URI
		// without percent-encoding and ParseResourceIndicators rejects
		// anything unparseable, so splitting on it cannot corrupt a
		// value that was valid when pushed.
		Resources: splitStoredResources(par.Resource),
	}
}

// splitStoredResources reverses joinResourcesForStorage. Returns nil for an
// empty input so an absent parameter stays absent rather than becoming a
// one-element slice holding "".
func splitStoredResources(stored string) []string {
	if stored == "" {
		return nil
	}
	return strings.Fields(stored)
}

// joinResourcesForStorage flattens the repeatable `resource` parameter for
// domain.PushedAuthorizationRequest, whose fields deliberately mirror the
// raw form values as strings (RFC 9126 §2.1 / ADR-0021) so one pipeline
// re-parses them regardless of transport.
func joinResourcesForStorage(resources []string) string {
	return strings.Join(resources, " ")
}

// redirectURIMatches enforces the exact-match policy from ADR-0009 — no
// substring, prefix, or query-difference tolerance.
func redirectURIMatches(registered []string, presented string) bool {
	if presented == "" {
		return false
	}
	return slices.Contains(registered, presented)
}

// validateAuthorizeParams returns ("", "") on success, or an RFC 6749 §5.2
// error code + description for the failure. The handler reports the error
// by redirecting to the (already validated) redirect_uri.
func validateAuthorizeParams(req authorizeRequest, client *domain.Client) (code, description string) {
	if req.ResponseType != "code" {
		return "unsupported_response_type", "only response_type=code is supported"
	}
	if req.CodeChallenge == "" {
		return "invalid_request", "code_challenge is required (PKCE-S256 mandatory)"
	}
	if req.CodeChallengeMethod != "S256" {
		return "invalid_request", "code_challenge_method must be S256"
	}
	requested := parseScopes(req.Scope)
	if !scopesAreSubset(requested, client.Scopes) {
		return "invalid_scope", "requested scope is not registered for client"
	}
	return "", ""
}

// parseScopes splits a space-delimited scope string per RFC 6749 §3.3.
// Returns nil for an empty input (matches "scope omitted" semantics).
func parseScopes(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Fields(s)
}

// scopesAreSubset reports whether every requested scope is in the allowed
// list. O(n+m) — builds a set once. An empty request is valid: callers can
// omit scope entirely (the issued token then carries the client's default).
func scopesAreSubset(requested, allowed []string) bool {
	if len(requested) == 0 {
		return true
	}
	allowedSet := make(map[string]struct{}, len(allowed))
	for _, s := range allowed {
		allowedSet[s] = struct{}{}
	}
	for _, s := range requested {
		if _, ok := allowedSet[s]; !ok {
			return false
		}
	}
	return true
}

// persistChallengeAndRedirect mints a fresh opaque ID, saves a LoginChallenge
// holding every authorize parameter, and 302s to login-ui. Extracted from
// Authorize to keep the cyclomatic complexity within bounds.
func (h *Handler) persistChallengeAndRedirect(
	w http.ResponseWriter,
	r *http.Request,
	req authorizeRequest,
	details []domain.AuthorizationDetail,
	resources []string,
) {
	id, err := h.generateOpaqueID()
	if err != nil {
		h.logger.Error("authorize: generate challenge id", "error", err)
		writeOAuthError(w, h.logger, "server_error", "internal server error", http.StatusInternalServerError)
		return
	}
	now := time.Now()
	maxAge, _ := strconvAtoiSafe(req.MaxAge)
	challenge := &domain.LoginChallenge{
		ID:                   id,
		ClientID:             req.ClientID,
		RedirectURI:          req.RedirectURI,
		Scopes:               parseScopes(req.Scope),
		State:                req.State,
		Nonce:                req.Nonce,
		CodeChallenge:        req.CodeChallenge,
		CodeChallengeMethod:  req.CodeChallengeMethod,
		Prompt:               parseScopes(req.Prompt),
		MaxAge:               maxAge,
		AcrValues:            parseScopes(req.AcrValues),
		AuthorizationDetails: details,
		Resources:            resources,
		CreatedAt:            now,
		ExpiresAt:            now.Add(h.authorize.ChallengeTTL),
	}
	if err := h.authorize.ChallengeRepo.Save(r.Context(), challenge); err != nil {
		h.logger.Error("authorize: save login challenge", "error", err)
		writeOAuthError(w, h.logger, "server_error", "internal server error", http.StatusInternalServerError)
		return
	}
	target := h.authorize.LoginUIURL + "/sign-in?login_challenge=" + url.QueryEscape(id)
	http.Redirect(w, r, target, http.StatusFound)
}

// generateOpaqueID returns 32 bytes of CSPRNG entropy hex-encoded, or the
// IDGenerator override when the AuthorizeConfig supplies one. 64 hex chars
// give 256 bits of entropy — collision-resistant well past the 5-minute
// TTL. Shared by the login-challenge ID and the PAR request_uri suffix
// (RFC 9126) — both need the same "opaque, unguessable token" property.
func (h *Handler) generateOpaqueID() (string, error) {
	if h.authorize.IDGenerator != nil {
		return h.authorize.IDGenerator()
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// PushAuthorize handles POST /oauth/par per RFC 9126 and ADR-0021. It
// authenticates the client exactly as /oauth/token does, runs the same
// parameter validation /oauth/authorize runs, and — on success — stores
// the request and returns an opaque request_uri the client presents to
// /oauth/authorize in place of the parameters themselves.
//
// @Summary      Pushed authorization request endpoint
// @Description  Accepts an authorization request via the back channel (RFC 9126, ADR-0021)
// @Tags         oauth
// @Accept       application/x-www-form-urlencoded
// @Produce      json
// @Success      201  {object}  map[string]interface{}
// @Router       /oauth/par [post]
func (h *Handler) PushAuthorize(w http.ResponseWriter, r *http.Request) {
	if h.authorize == nil {
		http.Error(w, "not yet implemented", http.StatusNotImplemented)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, h.logger, "invalid_request", "invalid form data", http.StatusBadRequest)
		return
	}
	clientID, clientSecret := readPARClientCredentials(r)
	if clientID == "" {
		writeOAuthError(w, h.logger, "invalid_request", "client_id is required", http.StatusBadRequest)
		return
	}
	client, err := h.clientAuth.Authenticate(r.Context(), clientID, clientSecret)
	if err != nil {
		writeOAuthError(w, h.logger, "invalid_client", "client authentication failed", http.StatusUnauthorized)
		return
	}

	req := parsePARRequest(r)
	req.ClientID = clientID // the authenticated identity is authoritative, not whatever the form claimed
	if !h.validatePARRequest(w, req, client) {
		return
	}
	h.savePARAndRespond(w, r, req)
}

// validatePARRequest runs the same parameter checks /oauth/authorize runs
// on the query-string path, writing the appropriate error response and
// returning false on the first failure. Extracted from PushAuthorize to
// keep its cyclomatic complexity within the project's cap of 7.
func (h *Handler) validatePARRequest(w http.ResponseWriter, req authorizeRequest, client *domain.Client) bool {
	if !redirectURIMatches(client.RedirectURIs, req.RedirectURI) {
		writeOAuthError(w, h.logger, "invalid_request", "redirect_uri not registered for client", http.StatusBadRequest)
		return false
	}
	if code, desc := validateAuthorizeParams(req, client); code != "" {
		writeOAuthError(w, h.logger, oauthErrorCode(code), desc, http.StatusBadRequest)
		return false
	}
	if _, err := domain.ParseAuthorizationDetails(req.AuthorizationDetails); err != nil {
		writeOAuthError(w, h.logger, "invalid_authorization_details", err.Error(), http.StatusBadRequest)
		return false
	}
	return true
}

// readPARClientCredentials extracts client_id/client_secret the same two
// ways the token endpoint does (Basic auth, then form fields) but — unlike
// readGrantClientCredentials — never rejects an empty secret itself. PAR
// must accept public clients (client_id alone, per ADR-0009), and the
// accept/reject decision belongs entirely to clientAuth.Authenticate,
// which already knows how to treat a registered public client correctly.
func readPARClientCredentials(r *http.Request) (clientID, clientSecret string) {
	if id, secret, ok := r.BasicAuth(); ok {
		return id, secret
	}
	return r.FormValue("client_id"), r.FormValue("client_secret")
}

// savePARAndRespond generates the request_uri, persists the request, and
// writes the 201 response. Extracted from PushAuthorize to keep its
// cyclomatic complexity within bounds.
func (h *Handler) savePARAndRespond(w http.ResponseWriter, r *http.Request, req authorizeRequest) {
	id, err := h.generateOpaqueID()
	if err != nil {
		h.logger.Error("par: generate request_uri", "error", err)
		writeOAuthError(w, h.logger, "server_error", "internal server error", http.StatusInternalServerError)
		return
	}
	requestURI := "urn:ietf:params:oauth:request_uri:" + id

	now := time.Now()
	par := &domain.PushedAuthorizationRequest{
		RequestURI:           requestURI,
		ClientID:             req.ClientID,
		ResponseType:         req.ResponseType,
		RedirectURI:          req.RedirectURI,
		Scope:                req.Scope,
		State:                req.State,
		Nonce:                req.Nonce,
		CodeChallenge:        req.CodeChallenge,
		CodeChallengeMethod:  req.CodeChallengeMethod,
		Prompt:               req.Prompt,
		MaxAge:               req.MaxAge,
		AuthorizationDetails: req.AuthorizationDetails,
		Resource:             joinResourcesForStorage(req.Resources),
		CreatedAt:            now,
		ExpiresAt:            now.Add(h.authorize.PARTTL),
	}
	if err := h.authorize.PARRepo.Save(r.Context(), par); err != nil {
		h.logger.Error("par: save pushed authorization request", "error", err)
		writeOAuthError(w, h.logger, "server_error", "internal server error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	httputil.WriteJSON(w, http.StatusCreated, pushAuthorizeResponse{
		RequestURI: requestURI,
		ExpiresIn:  int(h.authorize.PARTTL.Seconds()),
	})
}

// pushAuthorizeResponse is POST /oauth/par's success body (RFC 9126 §2.2).
type pushAuthorizeResponse struct {
	RequestURI string `json:"request_uri"`
	ExpiresIn  int    `json:"expires_in"`
}

// redirectAuthorizeError sends a 302 back to the client redirect_uri with
// ?error=&error_description=&state=&iss= per RFC 6749 §4.1.2.1 and RFC 9207
// §2. The redirect URI has already been validated against the client's
// registered list, so this path is safe to take.
func redirectAuthorizeError(w http.ResponseWriter, r *http.Request, redirectURI, state, code, description, issuer string) {
	target, err := url.Parse(redirectURI)
	if err != nil {
		// Defense in depth: a redirect_uri that matched the registered set but
		// fails to parse is a registry bug. Falling back to a 400 with the
		// error code keeps the user-agent off any unknown URI.
		http.Error(w, code, http.StatusBadRequest)
		return
	}
	q := target.Query()
	q.Set("error", code)
	if description != "" {
		q.Set("error_description", description)
	}
	if state != "" {
		q.Set("state", state)
	}
	if issuer != "" {
		q.Set("iss", issuer)
	}
	target.RawQuery = q.Encode()
	http.Redirect(w, r, target.String(), http.StatusFound)
}

// strconvAtoiSafe parses a non-negative integer; returns 0 on any failure.
// max_age is the only field where 0 is a meaningful "not requested" default,
// so swallowing the parse error matches the rest of the field shape.
func strconvAtoiSafe(s string) (int, bool) {
	if s == "" {
		return 0, true
	}
	n := 0
	for _, ch := range s {
		if ch < '0' || ch > '9' {
			return 0, false
		}
		n = n*10 + int(ch-'0')
	}
	return n, true
}

// Introspect handles POST /oauth/introspect.
//
// RFC 7662 §2.1: callers must authenticate. This endpoint accepts either a
// pre-shared bearer secret (Authorization: Bearer <secret>) or client credentials
// (Authorization: Basic or form body), whichever is configured.
//
// @Summary      Introspect token
// @Description  Validates and returns metadata for a token per RFC 7662
// @Tags         oauth
// @Accept       application/x-www-form-urlencoded
// @Produce      json
// @Param        token  formData  string  true  "Token to introspect"
// @Success      200  {object}  domain.IntrospectResponse
// @Failure      400  {object}  httputil.ErrorResponse
// @Router       /oauth/introspect [post]
func (h *Handler) Introspect(w http.ResponseWriter, r *http.Request) {
	// Per RFC 6819 §4.3.2: apply the same per-IP rate limit as the token endpoint.
	if !h.rateLimiter.Allow(clientIP(r)) {
		w.Header().Set("Retry-After", "60")
		writeOAuthError(w, h.logger, "server_error", "too many requests", http.StatusTooManyRequests)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil {
		// RFC 7662 §2.2: always return 200 with {"active": false} rather than a 4xx.
		// A 4xx from introspection can be misread by resource servers as a transient
		// error, causing them to allow the request through.
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		httputil.WriteJSON(w, http.StatusOK, domain.IntrospectResponse{Active: false})
		return
	}

	actor, ok := h.authenticateIntrospectionCaller(w, r)
	if !ok {
		return
	}

	// RFC 7662 §2.1: token_type_hint is an optional hint. Accept the field but do
	// not use it to optimize the lookup — optimization is not yet implemented.
	_ = r.FormValue("token_type_hint")

	token := r.FormValue("token")
	if token == "" {
		// RFC 7662 §2.2: a missing token cannot be active — return inactive rather than 400.
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		httputil.WriteJSON(w, http.StatusOK, domain.IntrospectResponse{Active: false})
		return
	}

	resp, err := h.introspector.Introspect(r.Context(), token)
	if err != nil {
		// RFC 7662 §2.2: infrastructure errors must not produce a non-200 response.
		// Resource servers may interpret non-200 as "allow through"; returning
		// {"active": false} is the safe, spec-compliant failure mode.
		logging.WithTraceFromContext(r.Context(), h.logger).Error("introspection failed", "error", err.Error())
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		httputil.WriteJSON(w, http.StatusOK, domain.IntrospectResponse{Active: false})
		return
	}

	// ADR-0018: every introspection emits a token_introspected event with
	// the caller as actor, the introspected token's subject as subject_id,
	// and the active/inactive outcome in attrs. ADR-0019: an emit failure
	// surfaces as the same RFC 7662-safe inactive response — non-2xx from
	// introspection is unsafe per §2.2.
	if err := h.emitTokenIntrospected(r.Context(), actor, resp); err != nil {
		logging.WithTraceFromContext(r.Context(), h.logger).Error("audit emit (token_introspected) failed", "error", err.Error())
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		httputil.WriteJSON(w, http.StatusOK, domain.IntrospectResponse{Active: false})
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	httputil.WriteJSON(w, http.StatusOK, resp)
}

// emitTokenIntrospected emits a token_introspected audit event per
// ADR-0018. The active/inactive outcome is carried in attrs because it is
// the result of the operation, not the authorization decision — the caller
// authenticated, so decision is always allow.
func (h *Handler) emitTokenIntrospected(ctx context.Context, actor string, resp *domain.IntrospectResponse) error {
	actorType := audit.ActorTypeService
	if actor == introspectionSecretActor {
		actorType = audit.ActorTypeService
	}
	return h.auditEmitter.Emit(ctx, audit.Event{
		EventType:      "token_introspected",
		Service:        h.auditService,
		ActorType:      actorType,
		ActorID:        actor,
		SubjectID:      resp.Subject,
		ClientID:       actor,
		Resource:       "token:access",
		ResourceKind:   audit.ResourceKindToken,
		ResourceID:     "access",
		ResourceParent: h.auditService,
		ResourcePath:   h.auditService + "/token/access",
		Action:         "introspect",
		Decision:       audit.DecisionAllow,
		Attrs: map[string]any{
			"active":              resp.Active,
			"introspected_jti":    resp.JTI,
			"introspected_client": resp.ClientID,
		},
	})
}

// authenticateIntrospectionCaller enforces RFC 7662 §2.1 caller authentication.
// When introspectionSecret is set: require Authorization: Bearer <secret>.
// Otherwise: require client credentials (Basic Auth or form body).
// Returns the authenticated actor identifier and true on success; an empty
// actor and false on failure (with a 401 already written to w).
func (h *Handler) authenticateIntrospectionCaller(w http.ResponseWriter, r *http.Request) (string, bool) {
	if h.introspectionSecret != "" {
		if authenticateWithSecret(w, r, h.introspectionSecret, h.logger) {
			return introspectionSecretActor, true
		}
		return "", false
	}
	return h.authenticateClientCredentials(w, r)
}

// authenticateWithSecret validates Authorization: Bearer <secret>.
// Returns false and writes a 401 WWW-Authenticate challenge if the header is absent or wrong.
func authenticateWithSecret(w http.ResponseWriter, r *http.Request, secret string, logger logging.Logger) bool {
	auth := r.Header.Get("Authorization")
	token := strings.TrimPrefix(auth, "Bearer ")
	if !strings.HasPrefix(auth, "Bearer ") || subtle.ConstantTimeCompare([]byte(token), []byte(secret)) != 1 {
		w.Header().Set("WWW-Authenticate", `Bearer realm="auth-server"`)
		writeOAuthError(w, logger, "invalid_client", "invalid introspection secret", http.StatusUnauthorized)
		return false
	}
	return true
}

// authenticateClientCredentials validates client credentials from Basic Auth or form body.
// Returns the authenticated client_id and true on success; empty actor and false
// on failure (with a 401 already written to w).
func (h *Handler) authenticateClientCredentials(w http.ResponseWriter, r *http.Request) (string, bool) {
	clientID, clientSecret, ok := r.BasicAuth()
	if !ok {
		clientID = r.FormValue("client_id")
		clientSecret = r.FormValue("client_secret")
	}
	if clientID == "" || clientSecret == "" {
		w.Header().Set("WWW-Authenticate", `Basic realm="auth-server"`)
		writeOAuthError(w, h.logger, "invalid_client", "client authentication required", http.StatusUnauthorized)
		return "", false
	}
	if _, err := h.clientAuth.Authenticate(r.Context(), clientID, clientSecret); err != nil {
		w.Header().Set("WWW-Authenticate", `Basic realm="auth-server"`)
		writeOAuthError(w, h.logger, "invalid_client", "client authentication failed", http.StatusUnauthorized)
		return "", false
	}
	return clientID, true
}

// Revoke handles POST /oauth/revoke.
//
// RFC 7009 §2: callers must authenticate with client credentials.
//
// @Summary      Revoke token
// @Description  Revokes a token per RFC 7009
// @Tags         oauth
// @Accept       application/x-www-form-urlencoded
// @Produce      json
// @Param        token  formData  string  true  "Token to revoke"
// @Success      200  "Token revoked"
// @Failure      400  {object}  httputil.ErrorResponse
// @Router       /oauth/revoke [post]
func (h *Handler) Revoke(w http.ResponseWriter, r *http.Request) {
	actor, token, ok := h.revokePreflight(w, r)
	if !ok {
		return
	}
	if !h.doRevoke(w, r, token) {
		return
	}
	// ADR-0018: emit token_revoked after successful revocation. Per
	// ADR-0019's paid-event policy a durable-sink failure fails the
	// request — the same shape as token issuance.
	if err := h.emitTokenRevoked(r.Context(), actor, r.FormValue("token_type_hint")); err != nil {
		h.logger.Error("audit emit (token_revoked) failed", "error", err.Error())
		writeOAuthError(w, h.logger, "server_error", "revocation succeeded but audit emit failed", http.StatusInternalServerError)
		return
	}
	// Success path: all error paths above return early.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusOK)
}

// revokePreflight runs the RFC 7009 §2.1 boilerplate (rate limit, body
// parse, client authentication, token_type_hint validation, token
// presence). Returns the authenticated actor, the token to revoke, and
// ok=true on success; on any failure it has already written the
// response and the caller must return.
func (h *Handler) revokePreflight(w http.ResponseWriter, r *http.Request) (actor, token string, ok bool) {
	// Per RFC 6819 §4.3.2: rate-limit revocation endpoint same as token endpoint.
	if !h.rateLimiter.Allow(clientIP(r)) {
		w.Header().Set("Retry-After", "60")
		writeOAuthError(w, h.logger, "server_error", "too many requests", http.StatusTooManyRequests)
		return "", "", false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, h.logger, "invalid_request", "invalid form data", http.StatusBadRequest)
		return "", "", false
	}
	// RFC 7009 §2: the revocation endpoint requires client authentication.
	actor, ok = h.authenticateClientCredentials(w, r)
	if !ok {
		return "", "", false
	}
	if !h.validateTokenTypeHint(w, r) {
		return "", "", false
	}
	token = r.FormValue("token")
	if token == "" {
		writeOAuthError(w, h.logger, "invalid_request", "token is required", http.StatusBadRequest)
		return "", "", false
	}
	return actor, token, true
}

// emitTokenRevoked emits a token_revoked audit event per ADR-0018. The
// token's subject is not parsed from the presented token — the token may
// already be invalid, and the revocation endpoint deliberately does not
// validate token contents (RFC 7009 §2.2). The actor is the authenticated
// client; that and the type hint are enough for an audit trail.
func (h *Handler) emitTokenRevoked(ctx context.Context, actor, typeHint string) error {
	return h.auditEmitter.Emit(ctx, audit.Event{
		EventType:      "token_revoked",
		Service:        h.auditService,
		ActorType:      audit.ActorTypeService,
		ActorID:        actor,
		ClientID:       actor,
		Resource:       "token:access",
		ResourceKind:   audit.ResourceKindToken,
		ResourceID:     "access",
		ResourceParent: h.auditService,
		ResourcePath:   h.auditService + "/token/access",
		Action:         "revoke",
		Decision:       audit.DecisionAllow,
		Attrs: map[string]any{
			"token_type_hint": typeHint,
		},
	})
}

// doRevoke calls the revoker and writes any necessary error response.
// Returns false only for genuine infrastructure failures (500 written).
// Token-not-found is treated as success per RFC 7009 §2.2.
func (h *Handler) doRevoke(w http.ResponseWriter, r *http.Request, token string) bool {
	err := h.revoker.Revoke(r.Context(), token)
	if err != nil && !apperrors.IsNotFound(err) {
		h.logger.Error("revocation failed", "error", err.Error())
		writeOAuthError(w, h.logger, "server_error", "revocation failed", http.StatusInternalServerError)
		return false
	}
	return true
}

// validateTokenTypeHint validates token_type_hint per RFC 7009 §2.2.
// Returns false and writes a 400 if the hint value is unrecognized.
// Known values (access_token, refresh_token, and empty) are accepted as advisory.
func (h *Handler) validateTokenTypeHint(w http.ResponseWriter, r *http.Request) bool {
	hint := r.FormValue("token_type_hint")
	if hint != "" && hint != "access_token" && hint != "refresh_token" {
		writeOAuthError(w, h.logger, unsupportedTokenType, "unsupported token type hint", http.StatusBadRequest)
		return false
	}
	return true
}

// Health handles GET /health.
//
// @Summary      Health check
// @Description  Returns service health status
// @Tags         health
// @Produce      json
// @Success      200  {object}  map[string]string
// @Router       /health [get]
func (h *Handler) Health(w http.ResponseWriter, _ *http.Request) {
	httputil.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// clientIP extracts the request's remote IP for rate-limiting.
// Strips the port if present.
func clientIP(r *http.Request) string {
	// Trust X-Forwarded-For only when deployed behind a known reverse proxy.
	// For the reference implementation, use the direct connection IP.
	ip := r.RemoteAddr
	if i := strings.LastIndex(ip, ":"); i > 0 {
		ip = ip[:i]
	}
	return ip
}

// requestURL reconstructs the request's URL — scheme, host, path, no query
// or fragment — for RFC 9449 §4.3 DPoP htu comparison. Built directly from
// the live request rather than any configured "public base URL" so this
// works correctly regardless of whether AUTH_METADATA_PUBLIC_BASE_URL is
// set (ADR-0025).
func requestURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if proto := r.Header.Get("X-Forwarded-Proto"); proto != "" {
		scheme = proto
	}
	return scheme + "://" + r.Host + r.URL.Path
}

// fixedWindowLimiter is a per-key fixed-window rate limiter.
// maxReqs requests are allowed per window; excess requests are rejected.
// Expired entries are evicted lazily on each window reset to prevent
// unbounded map growth under high cardinality of unique keys.
// Thread-safe via sync.Mutex.
type fixedWindowLimiter struct {
	mu      sync.Mutex
	buckets map[string]windowBucket
	maxReqs int
	window  time.Duration
}

type windowBucket struct {
	count int
	reset time.Time
}

func newFixedWindowLimiter(maxReqs int, window time.Duration) *fixedWindowLimiter {
	return &fixedWindowLimiter{
		buckets: make(map[string]windowBucket),
		maxReqs: maxReqs,
		window:  window,
	}
}

// Allow reports whether a request from key is within the rate limit.
func (l *fixedWindowLimiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	b, ok := l.buckets[key]
	if !ok || now.After(b.reset) {
		// Evict all expired entries lazily to prevent unbounded map growth.
		for k, v := range l.buckets {
			if now.After(v.reset) {
				delete(l.buckets, k)
			}
		}
		l.buckets[key] = windowBucket{count: 1, reset: now.Add(l.window)}
		return true
	}
	if b.count >= l.maxReqs {
		return false
	}
	b.count++
	l.buckets[key] = b
	return true
}

// tokenIssuerAdapter adapts the grant registry to the TokenIssuer port.
// The indirection keeps the HTTP handler decoupled from the concrete registry type —
// handler tests can stub IssueToken without wiring a full GrantStrategyRegistry.
type tokenIssuerAdapter struct {
	registry *application.GrantStrategyRegistry
}

func NewTokenIssuerAdapter(registry *application.GrantStrategyRegistry) ports.TokenIssuer {
	return &tokenIssuerAdapter{registry: registry}
}

func (a *tokenIssuerAdapter) IssueToken(ctx context.Context, req domain.GrantRequest) (*domain.GrantResponse, error) {
	return a.registry.Handle(ctx, req)
}

// introspectorSvc is the narrow interface required by tokenIntrospectorAdapter.
// Defining it here (at the adapter boundary) keeps the adapter decoupled from
// the concrete application.TokenService type.
type introspectorSvc interface {
	Introspect(ctx context.Context, raw string) (*domain.IntrospectResponse, error)
}

// revokerSvc is the narrow interface required by tokenRevokerAdapter.
type revokerSvc interface {
	Revoke(ctx context.Context, raw string) error
}

// tokenIntrospectorAdapter adapts any introspectorSvc to the TokenIntrospector port.
// Using the narrow introspectorSvc interface (defined here, not in application/) avoids
// importing the concrete TokenService type into this adapter layer.
type tokenIntrospectorAdapter struct {
	svc introspectorSvc
}

func NewTokenIntrospectorAdapter(svc introspectorSvc) ports.TokenIntrospector {
	return &tokenIntrospectorAdapter{svc: svc}
}

func (a *tokenIntrospectorAdapter) Introspect(ctx context.Context, raw string) (*domain.IntrospectResponse, error) {
	return a.svc.Introspect(ctx, raw)
}

// tokenRevokerAdapter adapts any revokerSvc to the TokenRevoker port.
// Same decoupling rationale as tokenIntrospectorAdapter — see revokerSvc above.
type tokenRevokerAdapter struct {
	svc revokerSvc
}

func NewTokenRevokerAdapter(svc revokerSvc) ports.TokenRevoker {
	return &tokenRevokerAdapter{svc: svc}
}

func (a *tokenRevokerAdapter) Revoke(ctx context.Context, raw string) error {
	return a.svc.Revoke(ctx, raw)
}
