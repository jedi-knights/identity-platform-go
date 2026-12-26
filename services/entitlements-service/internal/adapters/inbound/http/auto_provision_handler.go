package http

import (
	"net/http"

	"github.com/jedi-knights/go-platform/apperrors"
)

// autoProvisionResponse is the wire shape of POST
// /users/{user_id}/auto-provision. Non-nil arrays are always emitted
// so callers can `for code of activated` without a null guard.
type autoProvisionResponse struct {
	AccountID string   `json:"account_id"`
	Activated []string `json:"activated"`
	Skipped   []string `json:"skipped"`
}

// AutoProvisionUser handles POST /users/{user_id}/auto-provision.
//
// identity-service calls this once per newly-registered user, right
// after it creates the personal account. The handler activates every
// catalog plan with auto_provision_on_signup=TRUE for the user's
// personal account; repeat calls return the already-active plans in
// `skipped` so the caller can treat the operation as idempotent.
//
// Status codes:
//   - 200 OK — provisioned (or idempotent replay)
//   - 400 Bad Request — missing path {user_id} or X-Requester-User-ID header
//   - 403 Forbidden — requester does not match {user_id}
//   - 404 Not Found — no personal account exists for the user yet
//   - 500 Internal Server Error — anything unexpected
//
// Requester-header authorisation mirrors ListUserSeats / ListUserEntitlements;
// auth-server JWT integration will replace it with a validated claim.
//
// @Summary      Auto-provision default plans for a user
// @Description  Activates every catalog plan marked auto_provision_on_signup for the user's personal account. Idempotent — safe to call on signup retry.
// @Tags         users
// @Produce      json
// @Param        user_id              path    string  true  "User ID"
// @Param        X-Requester-User-ID  header  string  true  "Requester user ID (must equal path user_id)"
// @Success      200  {object}  autoProvisionResponse
// @Failure      400  {object}  map[string]string
// @Failure      403  {object}  map[string]string
// @Failure      404  {object}  map[string]string
// @Router       /users/{user_id}/auto-provision [post]
func (h *Handler) AutoProvisionUser(w http.ResponseWriter, r *http.Request) {
	userID := r.PathValue("user_id")
	if userID == "" {
		writeError(w, h.logger, http.StatusBadRequest, "invalid_request", "user_id path parameter is required")
		return
	}
	requester := r.Header.Get(requesterHeader)
	if requester == "" {
		writeError(w, h.logger, http.StatusBadRequest, "invalid_request", requesterHeader+" header is required")
		return
	}
	if requester != userID {
		writeAppError(w, h.logger, apperrors.New(apperrors.ErrCodeForbidden, "requester may only auto-provision own account"))
		return
	}
	res, err := h.accounts.AutoProvisionDefaultPlans(r.Context(), userID)
	if err != nil {
		writeAppError(w, h.logger, err)
		return
	}
	writeJSON(w, http.StatusOK, autoProvisionResponse{
		AccountID: res.AccountID,
		Activated: nilToEmpty(res.Activated),
		Skipped:   nilToEmpty(res.Skipped),
	})
}

// nilToEmpty guarantees a non-nil slice goes to the JSON encoder so
// the wire always serialises `[]` for "nothing in this bucket", never
// `null`. Resource servers can then `for code of activated` without
// a null guard.
func nilToEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
