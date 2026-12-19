// admin_accounts_handler.go handles the portal admin surface
// introduced by ADR-0034 Step 1: creating billing-only shell accounts
// keyed on a Stripe customer id, and looking them up by the same key.
//
// These endpoints are internal (reached only from login-ui and the
// cutline backfill script) — they follow the same no-HTTP-auth
// pattern the rest of this service uses, trusting the Fly 6PN
// boundary. A future ADR may add JWT-scope enforcement here; today
// consistency with the sibling handlers matters more.

package http

import (
	"encoding/json"
	"net/http"

	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/application"
)

// createShellAccountRequest is the wire shape POSTed to /admin/accounts.
// Mirrors application.CreateShellAccountRequest; the extra field in
// the application layer (if any evolves there) should not leak to
// the wire without an ADR.
type createShellAccountRequest struct {
	StripeCustomerID string `json:"stripe_customer_id"`
	DisplayName      string `json:"display_name"`
	BillingEmail     string `json:"billing_email"`
}

// adminAccountResponse is the wire shape for both POST /admin/accounts
// and GET /accounts/by-stripe-customer/{stripe_customer_id}. Carries
// the two fields downstream integrators actually need: the account
// UUID (the portfolio tenant_id per ADR-0034) and the Lago customer
// id (empty when Lago has not attached yet).
type adminAccountResponse struct {
	AccountID        string `json:"account_id"`
	StripeCustomerID string `json:"stripe_customer_id"`
	LagoCustomerID   string `json:"lago_customer_id"`
	BillingEmail     string `json:"billing_email"`
	DisplayName      string `json:"display_name"`
	Created          bool   `json:"created"` // true only on the insert path
}

// AdminCreateAccount handles POST /admin/accounts.
//
// Status codes:
//   - 201 Created on a fresh shell insert
//   - 200 OK     on an idempotent replay (same stripe_customer_id)
//   - 400 Bad Request on malformed body or missing required fields
//   - 500 Internal Server Error on any other failure
//
// The 201/200 split lets callers (login-ui, cutline backfill)
// distinguish "just created" from "already existed" without a
// separate probe — matches the CreatePersonalAccount handler.
func (h *Handler) AdminCreateAccount(w http.ResponseWriter, r *http.Request) {
	var req createShellAccountRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, h.logger, http.StatusBadRequest, "invalid_request", "malformed JSON body")
		return
	}
	acc, created, err := h.accounts.CreateShellAccount(r.Context(), application.CreateShellAccountRequest{
		StripeCustomerID: req.StripeCustomerID,
		DisplayName:      req.DisplayName,
		BillingEmail:     req.BillingEmail,
	})
	if err != nil {
		writeAppError(w, h.logger, err)
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(w, status, adminAccountResponse{
		AccountID:        acc.ID,
		StripeCustomerID: acc.StripeCustomerID,
		LagoCustomerID:   acc.LagoCustomerID,
		BillingEmail:     acc.BillingEmail,
		DisplayName:      acc.DisplayName,
		Created:          created,
	})
}

// GetAccountByStripeCustomer handles
// GET /accounts/by-stripe-customer/{stripe_customer_id}.
//
// Status codes:
//   - 200 OK     when the account exists
//   - 400 Bad Request when the path value is empty
//   - 404 Not Found when no account is attached to this stripe_customer_id
//   - 500 Internal Server Error on any other failure
//
// Used by cutline's backfill script (ADR-0005 §4) to translate every
// existing cutline.customers.stripe_customer_id into an accounts.id
// UUID. Response field Created is always false — read operations do
// not create.
func (h *Handler) GetAccountByStripeCustomer(w http.ResponseWriter, r *http.Request) {
	stripeCustomerID := r.PathValue("stripe_customer_id")
	acc, err := h.accounts.GetAccountByStripeCustomer(r.Context(), stripeCustomerID)
	if err != nil {
		writeAppError(w, h.logger, err)
		return
	}
	writeJSON(w, http.StatusOK, adminAccountResponse{
		AccountID:        acc.ID,
		StripeCustomerID: acc.StripeCustomerID,
		LagoCustomerID:   acc.LagoCustomerID,
		BillingEmail:     acc.BillingEmail,
		DisplayName:      acc.DisplayName,
		Created:          false,
	})
}
