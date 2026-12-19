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
func NewRouter(h *Handler, logger logging.Logger, stripeWebhook http.Handler) http.Handler {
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
	mux.HandleFunc("GET /portal/plans", h.PortalPlansGet)
	mux.HandleFunc("POST /portal/checkout", h.PortalCheckoutPost)
	mux.HandleFunc("GET /portal/dashboard", h.PortalDashboardGet)
	mux.HandleFunc("GET /accounts", h.AccountsGet)
	mux.HandleFunc("POST /accounts", h.AccountsPost)
	if stripeWebhook != nil {
		mux.Handle("POST /stripe/webhook", stripeWebhook)
	}

	return httpmw.Stack(logger)(mux)
}
