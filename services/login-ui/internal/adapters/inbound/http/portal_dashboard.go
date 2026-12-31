// portal_dashboard.go hosts the ADR-0033 Phase 2 metered-usage
// dashboard. A signed-in customer lands on GET /portal/dashboard,
// the handler calls ports.UsageReader for the aggregated current-
// invoice-in-progress picture, and the template renders per-backend
// subscription tiles with the running headline charge.
//
// Composition-root wiring is optional: WithUsageReader toggles the
// route from 503 to 200. Phase 2 operators enable this once they
// have Lago BMs seeded (ADR-0006 §4); earlier deploys keep the
// route unregistered-as-503 posture every other portal surface uses.
//
// Phase 3 small-form plan changes: when billing is wired, the
// template exposes a "Manage billing" link to /billing/portal, which
// opens the Stripe Customer Portal. Cancel + swap-within-product-
// family flow through there; the resulting customer.subscription.*
// events reach backends via the existing OnSubscriptionLifecycle
// fan-out (ADR-0033 §4). login-ui does not own a mutation surface in
// this form — Stripe's hosted UI is the system of record for every
// line-item change.
package http

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/ports"
)

// WithUsageReader wires the Phase 2 dashboard's outbound Lago
// reader. Passing nil leaves GET /portal/dashboard disabled (503).
func (h *Handler) WithUsageReader(r ports.UsageReader) *Handler {
	h.usageReader = r
	return h
}

// portalDashboardView is the template model. Mirrors
// portalPlansView's identity threading (TenantID from a query param;
// a future session-cookie layer sources this from the cookie).
//
// BillingPortalHref is non-empty only when billing is wired — empty
// hides the "Manage billing" CTA cleanly rather than linking to a
// 503.
type portalDashboardView struct {
	TenantID          string
	Summary           *ports.UsageSummary
	Error             string
	BillingPortalHref string
}

// PortalDashboardGet renders the metered-usage dashboard.
//
// Returns 503 when WithUsageReader was not wired. 400 when the
// required ?tenant= query parameter is missing. 500 when the
// Lago-side call fails. 200 with an empty-state block when the
// tenant has no active subscriptions.
//
// @Summary      Render ADR-0033 portal usage dashboard
// @Description  Aggregates per-backend Lago current-usage keyed on tenant_id
// @Tags         portal
// @Produce      html
// @Param        tenant   query  string  true  "Tenant id (ADR-0034 account root)"
// @Success      200  "HTML page"
// @Failure      400  "Missing tenant"
// @Failure      500  "Lago read failed"
// @Failure      503  "UsageReader not configured"
// @Router       /portal/dashboard [get]
func (h *Handler) PortalDashboardGet(w http.ResponseWriter, r *http.Request) {
	if h.usageReader == nil {
		http.Error(w, "dashboard not configured", http.StatusServiceUnavailable)
		return
	}
	tenantID := r.URL.Query().Get("tenant")
	if tenantID == "" {
		http.Error(w, "tenant is required", http.StatusBadRequest)
		return
	}
	summary, err := h.usageReader.FetchUsage(r.Context(), tenantID)
	if err != nil {
		h.logger.Error("portal-dashboard: fetch usage failed",
			"error", err, "tenant", tenantID)
		http.Error(w, "could not load usage", http.StatusInternalServerError)
		return
	}
	h.renderPortalDashboard(w, portalDashboardView{
		TenantID:          tenantID,
		Summary:           summary,
		BillingPortalHref: h.billingPortalHref(tenantID),
	})
}

// billingPortalHref returns the /billing/portal URL threaded with the
// dashboard tenant as the subject, or "" when billing is unwired.
// Per ADR-0034 the tenant root is an identity-service account whose
// id doubles as the authenticated subject, so threading the tenant
// value as ?subject= resolves to the same Lago customer /billing/
// portal expects. net/url.QueryEscape on the tenant value keeps the
// link safe for operator-provided tenant ids with reserved characters.
func (h *Handler) billingPortalHref(tenantID string) string {
	if h.billing == nil {
		return ""
	}
	return urlPrefix + "/billing/portal?subject=" + url.QueryEscape(tenantID)
}

// renderPortalDashboard writes the template response. Logs on
// failure rather than panicking — a template bug is an operator-
// visible regression, not grounds to tear down the process.
func (h *Handler) renderPortalDashboard(w http.ResponseWriter, view portalDashboardView) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := portalDashboardTemplate.ExecuteTemplate(w, "base", view); err != nil {
		h.logger.Error("portal-dashboard: template execution failed", "error", err)
	}
}

// FormatCentsUSD renders a cent-denominated amount as a USD display
// string. Exported so the template's {{ FormatCentsUSD .AmountCents }}
// call resolves against a single formatter rather than re-deriving
// on each tile. A future multi-currency template can thread the
// currency code and pick the right formatter at call time.
func FormatCentsUSD(cents int64) string {
	whole := cents / 100
	fraction := cents % 100
	if fraction < 0 {
		fraction = -fraction
	}
	return fmt.Sprintf("$%d.%02d", whole, fraction)
}
