package http

import (
	"net/http"

	"github.com/jedi-knights/go-platform/apperrors"
)

// billingPortalResponse is the wire shape of GET
// /users/{user_id}/billing-portal. PortalURL is the short-lived
// signed URL Lago returns; the caller redirects the user to it
// directly rather than storing the value.
type billingPortalResponse struct {
	PortalURL string `json:"portal_url"`
}

// BillingPortal handles GET /users/{user_id}/billing-portal.
//
// Delegates to AccountService.EnsureBillingPortal — the use case
// upserts the Lago customer on first call, reuses the stored
// lago_customer_id on later calls, and always asks Lago for a fresh
// signed portal URL so the response is never stale.
//
// Status codes:
//   - 200 OK — portal URL returned
//   - 400 Bad Request — missing path {user_id} or X-Requester-User-ID header
//   - 403 Forbidden — requester does not match {user_id}
//   - 404 Not Found — no personal account exists for the user yet
//   - 503 Unavailable — billing portal is not wired (LAGO_API_URL empty)
//
// @Summary      Get the hosted billing-portal URL for a user
// @Description  Lazily creates a Lago customer for the account on first call, then returns a short-lived signed URL to Lago's hosted customer portal. Aurora's /trial-expired "Add payment method" CTA redirects here.
// @Tags         users
// @Produce      json
// @Param        user_id              path    string  true  "User ID"
// @Param        X-Requester-User-ID  header  string  true  "Requester user ID (must equal path user_id)"
// @Success      200  {object}  billingPortalResponse
// @Failure      400  {object}  map[string]string
// @Failure      403  {object}  map[string]string
// @Failure      404  {object}  map[string]string
// @Failure      503  {object}  map[string]string
// @Router       /users/{user_id}/billing-portal [get]
func (h *Handler) BillingPortal(w http.ResponseWriter, r *http.Request) {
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
		writeAppError(w, h.logger, apperrors.New(apperrors.ErrCodeForbidden, "requester may only open own billing portal"))
		return
	}
	res, err := h.accounts.EnsureBillingPortal(r.Context(), userID)
	if err != nil {
		writeAppError(w, h.logger, err)
		return
	}
	writeJSON(w, http.StatusOK, billingPortalResponse{PortalURL: res.PortalURL})
}
