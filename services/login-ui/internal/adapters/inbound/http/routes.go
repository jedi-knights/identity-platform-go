package http

import (
	"net/http"

	"github.com/jedi-knights/go-logging/pkg/logging"
	"github.com/jedi-knights/go-platform/httpmw"
)

// NewRouter builds the login-ui HTTP mux and wraps it with the platform
// middleware stack (httpmw.Stack): request ID, trace ID, panic recovery, and
// access logging, in that order.
//
// stripeWebhook is optional — when non-nil the ADR-0033 /stripe/webhook
// route is registered. The composition root passes nil when the Stripe
// webhook signing secret is unset, so the endpoint is omitted rather
// than serving 503 (Stripe treats a 404 as a config error the operator
// has to fix; a 503 would make Stripe retry indefinitely).
//
// basePath is the portal URL prefix (LOGIN_UI_PORTAL_BASE_PATH):
//   - "" (default) — routes mount at /sign-in, /billing/checkout, etc.
//     (the pre-apex-mount standalone deploy).
//   - "/portal" — the mux is wrapped in http.StripPrefix so inbound
//     /portal/sign-in dispatches to the existing /sign-in handler and
//     routes.go patterns stay unchanged. The jk-api-gateway passes the
//     full path through (no edge stripping) so /portal/* arrives here
//     intact. See jedi-knights/architecture docs/portal-on-apex.md.
//
// basePath is also written to the package-level urlPrefix global so the
// template funcmap and the Go URL builders emit prefix-aware paths.
func NewRouter(h *Handler, logger logging.Logger, stripeWebhook http.Handler, basePath string) http.Handler {
	SetURLPrefix(basePath)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", h.Health)
	mux.HandleFunc("GET /sign-in", h.SignInGet)
	mux.HandleFunc("POST /sign-in", h.SignInPost)
	mux.HandleFunc("GET /sign-up", h.SignUpGet)
	mux.HandleFunc("POST /sign-up", h.SignUpPost)
	mux.HandleFunc("GET /forgot-password", h.ForgotPasswordGet)
	mux.HandleFunc("POST /forgot-password", h.ForgotPasswordPost)
	mux.HandleFunc("GET /reset-password", h.ResetPasswordGet)
	mux.HandleFunc("POST /reset-password", h.ResetPasswordPost)
	mux.HandleFunc("GET /device", h.DeviceGet)
	mux.HandleFunc("POST /device", h.DevicePost)
	mux.HandleFunc("GET /billing/plans", h.PlansGet)
	mux.HandleFunc("POST /billing/checkout", h.CheckoutPost)
	mux.HandleFunc("GET /billing/portal", h.PortalGet)
	mux.HandleFunc("GET /billing/return", h.ReturnGet)
	// ADR-0033 portal flow routes mount at bare paths. When basePath is
	// "/portal" (the apex path mount), the StripPrefix wrap below maps
	// external /portal/plans → /plans, /portal/checkout → /checkout,
	// /portal/dashboard → /dashboard — preserving the trajectory's
	// user-facing URL shape (jedi-knights.tech/portal/dashboard, not
	// /portal/portal/dashboard).
	mux.HandleFunc("GET /plans", h.PortalPlansGet)
	mux.HandleFunc("POST /checkout", h.PortalCheckoutPost)
	mux.HandleFunc("GET /dashboard", h.PortalDashboardGet)
	mux.HandleFunc("GET /accounts", h.AccountsGet)
	mux.HandleFunc("POST /accounts", h.AccountsPost)
	if stripeWebhook != nil {
		mux.Handle("POST /stripe/webhook", stripeWebhook)
	}

	// /health keeps answering at the bare path so Fly's internal
	// health probe (fly.login-ui.toml [[http_service.checks]] GET
	// /health) does not have to know about the prefix. /stripe/webhook
	// keeps answering bare because Stripe's dashboard already carries
	// the pre-prefix URL; splitting the webhook off here is cheaper
	// than a Stripe-side migration.
	var handler http.Handler = mux
	if basePath != "" {
		prefixed := http.NewServeMux()
		prefixed.Handle(basePath+"/", http.StripPrefix(basePath, mux))
		prefixed.Handle("GET /health", http.HandlerFunc(h.Health))
		if stripeWebhook != nil {
			prefixed.Handle("POST /stripe/webhook", stripeWebhook)
		}
		handler = prefixed
	}

	return httpmw.Stack(logger)(handler)
}
