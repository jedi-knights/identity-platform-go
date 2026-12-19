// portal_checkout.go hosts the ADR-0033 POST /portal/checkout inbound
// adapter. The route drives the checkout.Aggregator use case — opens one
// Stripe Subscription Checkout Session carrying one line item per
// selected bundle, persists a pending record, and redirects the user to
// the hosted Stripe URL. The webhook listener (ADR-0033 §5) is the
// server side of that flow; here we only do the pre-redirect leg.
package http

import (
	"context"
	"net/http"
	"strings"

	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/usecase/checkout"
)

// PortalCheckoutOpener is the use-case port the inbound adapter
// depends on. The checkout aggregator (internal/usecase/checkout)
// satisfies it structurally — the handler package declares its own
// interface so tests can inject a fake without pulling in the
// aggregator's fan-out dependencies.
type PortalCheckoutOpener interface {
	OpenCheckout(ctx context.Context, req checkout.OpenCheckoutRequest) (*checkout.OpenCheckoutResult, error)
}

// WithPortalAggregator wires the ADR-0033 unified-portal aggregator.
// Passing nil leaves POST /portal/checkout disabled (503). Returns the
// receiver so composition-root construction chains cleanly.
func (h *Handler) WithPortalAggregator(opener PortalCheckoutOpener) *Handler {
	h.portalOpener = opener
	return h
}

// portalCheckoutForm is the parsed POST /portal/checkout body. TenantID
// is the portfolio-wide account root (ADR-0034); BundleIDs are the
// user's selection from the ADR-0033 service catalog. Email becomes the
// Stripe Customer's email so the hosted Checkout page pre-fills it.
// ReturnTo / SuccessURL / CancelURL are both operator-configurable but
// may be overridden per-request — Stripe only sees whichever absolute
// URL we send.
type portalCheckoutForm struct {
	TenantID   string
	Email      string
	BundleIDs  []string
	SuccessURL string
	CancelURL  string
}

// PortalCheckoutPost handles the ADR-0033 unified-portal submission.
// Form fields (application/x-www-form-urlencoded):
//
//   - tenant_id   — required, the portfolio account root (ADR-0034)
//   - email       — required, used for the Stripe Customer email
//   - bundle_ids  — required, repeated field: one value per selected
//     bundle (or a single comma-separated string)
//   - success_url — optional override of the configured success URL
//   - cancel_url  — optional override of the configured cancel URL
//
// Response codes:
//
//   - 302 → the Stripe Checkout URL on success
//   - 400 when a required field is missing
//   - 500 when the aggregator / Stripe call fails
//   - 503 when the portal aggregator is not wired
//
// @Summary      Start unified Stripe Checkout for one or more bundles
// @Description  ADR-0033 federated portal — opens one Stripe Checkout Session with N line items
// @Tags         portal
// @Accept       application/x-www-form-urlencoded
// @Param        tenant_id    formData  string  true   "Portfolio tenant id (ADR-0034)"
// @Param        email        formData  string  true   "Customer email"
// @Param        bundle_ids   formData  string  true   "Bundle ids (repeat field or comma-separated)"
// @Param        success_url  formData  string  false  "Override success URL"
// @Param        cancel_url   formData  string  false  "Override cancel URL"
// @Success      302  "Redirect to Stripe Checkout"
// @Failure      400  "Missing or invalid field"
// @Failure      500  "Checkout aggregator failed"
// @Failure      503  "Portal aggregator not configured"
// @Router       /portal/checkout [post]
func (h *Handler) PortalCheckoutPost(w http.ResponseWriter, r *http.Request) {
	if h.portalOpener == nil {
		http.Error(w, "portal not configured", http.StatusServiceUnavailable)
		return
	}
	form, ok := parsePortalCheckoutForm(w, r, h.billingSuccessURL, h.billingCancelURL)
	if !ok {
		return
	}
	result, err := h.portalOpener.OpenCheckout(r.Context(), checkout.OpenCheckoutRequest{
		TenantID:   form.TenantID,
		Email:      form.Email,
		BundleIDs:  form.BundleIDs,
		SuccessURL: form.SuccessURL,
		CancelURL:  form.CancelURL,
	})
	if err != nil {
		h.logger.Error("portal: open checkout failed",
			"error", err,
			"tenant_id", form.TenantID,
			"bundles", form.BundleIDs)
		http.Error(w, "could not start checkout", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, result.URL, http.StatusFound)
}

// parsePortalCheckoutForm reads and validates the request body. Writes
// the appropriate HTTP error and returns ok=false on any failure so the
// caller can return without further logic.
//
// defaultSuccess / defaultCancel are the handler's configured URLs;
// per-request overrides win when present.
func parsePortalCheckoutForm(w http.ResponseWriter, r *http.Request, defaultSuccess, defaultCancel string) (portalCheckoutForm, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return portalCheckoutForm{}, false
	}
	form := portalCheckoutForm{
		TenantID:   r.PostForm.Get("tenant_id"),
		Email:      r.PostForm.Get("email"),
		BundleIDs:  collectBundleIDs(r.PostForm["bundle_ids"]),
		SuccessURL: firstNonEmpty(r.PostForm.Get("success_url"), defaultSuccess),
		CancelURL:  firstNonEmpty(r.PostForm.Get("cancel_url"), defaultCancel),
	}
	if form.TenantID == "" {
		http.Error(w, "tenant_id is required", http.StatusBadRequest)
		return portalCheckoutForm{}, false
	}
	if form.Email == "" {
		http.Error(w, "email is required", http.StatusBadRequest)
		return portalCheckoutForm{}, false
	}
	if len(form.BundleIDs) == 0 {
		http.Error(w, "bundle_ids is required", http.StatusBadRequest)
		return portalCheckoutForm{}, false
	}
	if form.SuccessURL == "" {
		http.Error(w, "success_url is required", http.StatusBadRequest)
		return portalCheckoutForm{}, false
	}
	if form.CancelURL == "" {
		http.Error(w, "cancel_url is required", http.StatusBadRequest)
		return portalCheckoutForm{}, false
	}
	return form, true
}

// collectBundleIDs normalises the two accepted wire shapes. Repeated
// form fields (`bundle_ids=a&bundle_ids=b`) and a single comma-separated
// value (`bundle_ids=a,b`) both land as `["a","b"]`. Empty strings are
// dropped so a trailing comma does not create an empty bundle that the
// aggregator rejects as BadRequest downstream.
func collectBundleIDs(raw []string) []string {
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		for _, part := range strings.Split(entry, ",") {
			part = strings.TrimSpace(part)
			if part != "" {
				out = append(out, part)
			}
		}
	}
	return out
}

// firstNonEmpty returns primary when non-empty, otherwise fallback.
func firstNonEmpty(primary, fallback string) string {
	if primary != "" {
		return primary
	}
	return fallback
}
