// portal_plans.go hosts the ADR-0033 service-catalog UI. A signed-in
// prospect lands here, picks any combination of OAuth / Cutline /
// Holocron / MCP bundles via checkboxes, and submits one form that
// POSTs to /portal/checkout — which opens a single Stripe Checkout
// Session with one line item per selected bundle.
//
// Kept separate from the legacy /billing/plans route (single-plan
// Touchline flow). Both routes coexist during the ADR-0033 transition:
// operators switch customers over by directing new sign-ups to
// /portal/plans. Deleting /billing/plans is Phase 3 territory.
package http

import (
	"net/http"
)

// PortalBundle is one renderable bundle in the catalog grid. The
// composition root supplies this via PortalCatalog; the handler
// does not fetch it from entitlements-service today — the Stripe
// price_id is a deploy-time constant and the catalog is static per
// release, so a config-time injection matches the operational reality.
type PortalBundle struct {
	// BundleID matches the login-ui BundlePriceMap key. Flows onto
	// the POST /portal/checkout body as a bundle_ids entry.
	BundleID string

	// Name is the short human-readable label (e.g. "NWSL — Tier 1").
	Name string

	// Description is the optional one-paragraph explanation under
	// the name. Empty renders as no description block.
	Description string

	// DisplayPrice is the already-formatted price string the
	// composition root computed from Stripe + Lago. Rendering stays
	// a presentation concern; the handler does not re-format.
	DisplayPrice string
}

// PortalCatalogService groups bundles by the product family they
// belong to. Matches the ADR-0033 §1 "grouped by product family"
// requirement — operators and prospects see OAuth, MCP, Cutline,
// Holocron as distinct sections rather than a flat list.
type PortalCatalogService struct {
	// ServiceID is the stable identifier the aggregator uses to
	// route provisioning. Values today are "oauth", "cutline",
	// "holocron", "mcp-nwsl", "mcp-ecnl".
	ServiceID string

	// DisplayName is the section heading ("Cutline", "MCP: NWSL", …).
	DisplayName string

	// Description is an optional one-liner under the section
	// heading. Empty renders as no description.
	Description string

	// Bundles is the list of selectable bundles in this section.
	// At least one bundle per service in the catalog; zero-bundle
	// services simply do not appear.
	Bundles []PortalBundle
}

// PortalCatalog is the full renderable set the handler walks. The
// composition root constructs it once at startup from env config
// (operator can override the display strings without a deploy by
// editing the config block and restarting). A nil / empty catalog
// disables the route (503), matching the pattern for other
// composition-root-supplied dependencies on this handler.
type PortalCatalog struct {
	Services []PortalCatalogService
}

// WithPortalCatalog wires the catalog the GET /portal/plans route
// renders. Passing nil (or a zero-value PortalCatalog) leaves the
// route unregistered for pre-portal deploys. Returns the receiver
// so composition-root construction chains cleanly.
func (h *Handler) WithPortalCatalog(c *PortalCatalog) *Handler {
	h.portalCatalog = c
	return h
}

// portalPlansView is the data the portal-plans.html template renders
// against. Mirrors the shape plansView uses for the Touchline flow
// (Subject / AccountID / etc. survive the GET→POST handoff via
// hidden form fields).
type portalPlansView struct {
	// TenantID is the portfolio tenant root (ADR-0034) — threaded
	// through the GET query string (?tenant=...) and echoed to the
	// POST body as the tenant_id hidden field. A future session-
	// cookie layer sources this from the signed cookie instead;
	// the query-param path matches the Touchline /billing/plans
	// convention until that lands.
	TenantID string

	// Email is pre-filled on the Stripe Checkout page via
	// Session.CustomerEmail. Echoed verbatim from ?email= on GET.
	Email string

	// ReturnTo survives the checkout round-trip — same contract
	// as plansView.ReturnTo.
	ReturnTo string

	// Services carries the bundle catalog grouped by family.
	Services []PortalCatalogService

	// Error renders a banner above the catalog on validation
	// failures. Empty = no banner.
	Error string
}

// PortalPlansGet renders the ADR-0033 service catalog. The route
// is a GET with query parameters carrying identity (?tenant=&email=)
// — a future session-cookie layer replaces the query threading
// without changing the template or the POST handler.
//
// Returns 503 when WithPortalCatalog was not wired at composition
// time, matching every other optional-dep gate on this handler.
// Returns 200 with an empty-state block when the catalog is wired
// but contains no services (operator seed in progress).
//
// @Summary      Render ADR-0033 portal service catalog
// @Description  Grouped-by-family bundle picker. Submits to /portal/checkout.
// @Tags         portal
// @Produce      html
// @Param        tenant      query  string  false  "Tenant id to carry through to checkout"
// @Param        email       query  string  false  "Prefill email on Stripe Checkout"
// @Param        return_to   query  string  false  "Originating-app URL to return to on success"
// @Success      200  "HTML page"
// @Failure      503  "Portal catalog not configured"
// @Router       /portal/plans [get]
func (h *Handler) PortalPlansGet(w http.ResponseWriter, r *http.Request) {
	if h.portalCatalog == nil {
		http.Error(w, "portal catalog not configured", http.StatusServiceUnavailable)
		return
	}
	view := portalPlansView{
		TenantID: r.URL.Query().Get("tenant"),
		Email:    r.URL.Query().Get("email"),
		ReturnTo: r.URL.Query().Get("return_to"),
		Services: h.portalCatalog.Services,
	}
	h.renderPortalPlans(w, view)
}

// renderPortalPlans writes the template response. Logs on failure
// rather than panicking — a template bug is an operator-visible
// regression, not grounds to tear down the process.
func (h *Handler) renderPortalPlans(w http.ResponseWriter, view portalPlansView) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := portalPlansTemplate.ExecuteTemplate(w, "base", view); err != nil {
		h.logger.Error("portal-plans: template execution failed", "error", err)
	}
}
