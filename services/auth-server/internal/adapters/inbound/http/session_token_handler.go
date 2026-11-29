package http

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/jedi-knights/go-logging/pkg/logging"
	"github.com/jedi-knights/go-platform/httputil"

	"github.com/ocrosby/identity-platform-go/services/auth-server/internal/application"
)

// SessionTokenMinter is the inbound-side view of application.SessionTokenService.
// Narrow to make the handler unit-testable without threading full application
// wiring through tests.
type SessionTokenMinter interface {
	Mint(ctx context.Context, req application.MintSessionTokenRequest) (*application.MintSessionTokenResponse, error)
}

// SessionTokenHandler serves POST /internal/mint-session-token. This is
// NOT an OAuth grant — it is a bespoke internal endpoint for first-party
// onboarded apps whose end users sign in via an email + password form
// hosted on the relying app's own domain. See ADR-0030.
//
// The handler is intended to be reachable only over the 6PN internal
// network. Deployments enforce that by binding the service to the
// private listener and not exposing /internal/* through the public edge.
type SessionTokenHandler struct {
	minter SessionTokenMinter
	logger logging.Logger
}

// NewSessionTokenHandler constructs the handler.
func NewSessionTokenHandler(minter SessionTokenMinter, logger logging.Logger) *SessionTokenHandler {
	return &SessionTokenHandler{minter: minter, logger: logger}
}

// mintSessionTokenRequest is the wire-format body.
type mintSessionTokenRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	Audience string `json:"audience"`
}

// mintSessionTokenResponse is the wire-format success response. Shape
// mirrors the OAuth token-endpoint envelope so first-party callers can
// parse session-token responses and OAuth responses uniformly.
type mintSessionTokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
}

// Mint handles POST /internal/mint-session-token.
//
// @Summary      Mint session token for first-party app
// @Description  Validates email+password via identity-service, mints an RS256 JWT access token. NOT an OAuth grant — internal/6PN-only.
// @Tags         internal
// @Accept       json
// @Produce      json
// @Param        request  body      mintSessionTokenRequest   true  "Session token request"
// @Success      200      {object}  mintSessionTokenResponse
// @Failure      400      {object}  httputil.ErrorResponse  "invalid audience or body"
// @Failure      401      {object}  httputil.ErrorResponse  "invalid credentials"
// @Failure      502      {object}  httputil.ErrorResponse  "identity-service unavailable"
// @Router       /internal/mint-session-token [post]
func (h *SessionTokenHandler) Mint(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // 1 MB cap
	var body mintSessionTokenRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		httputil.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}

	resp, err := h.minter.Mint(r.Context(), application.MintSessionTokenRequest{
		Email:    body.Email,
		Password: body.Password,
		Audience: body.Audience,
	})
	if err != nil {
		h.writeMintError(w, err)
		return
	}

	httputil.WriteJSON(w, http.StatusOK, mintSessionTokenResponse{
		AccessToken: resp.AccessToken,
		TokenType:   "Bearer",
		ExpiresIn:   resp.ExpiresIn,
	})
}

// writeMintError maps service sentinels to HTTP status codes. Shape
// matches the httputil error envelope used elsewhere so clients parsing
// error responses see one consistent format.
func (h *SessionTokenHandler) writeMintError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, application.ErrInvalidAudience):
		httputil.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_audience"})
	case errors.Is(err, application.ErrInvalidCredentials):
		httputil.WriteJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_credentials"})
	case errors.Is(err, application.ErrIdentityUnavailable):
		h.logger.Error("identity-service unavailable", "error", err.Error())
		httputil.WriteJSON(w, http.StatusBadGateway, map[string]string{"error": "identity_service_unavailable"})
	default:
		h.logger.Error("mint session token failed", "error", err.Error())
		httputil.WriteJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal_error"})
	}
}
