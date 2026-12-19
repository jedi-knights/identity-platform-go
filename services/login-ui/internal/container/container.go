// Package container wires the login-ui service's dependencies through the
// platform DI container. Resolution from the returned container is
// restricted to the composition root in cmd/main.go; business code
// receives its dependencies via constructor parameters.
package container

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/jedi-knights/go-logging/pkg/logging"
	"github.com/jedi-knights/go-platform/apperrors"
	"github.com/jedi-knights/go-platform/audit"
	platform "github.com/jedi-knights/go-platform/container"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"

	inboundhttp "github.com/ocrosby/identity-platform-go/services/login-ui/internal/adapters/inbound/http"
	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/adapters/outbound/authserver"
	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/adapters/outbound/entitlementsservice"
	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/adapters/outbound/identityservice"
	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/adapters/outbound/lago"
	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/config"
	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/observability"
	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/ports"
	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/usecase/checkout"
)

// New constructs and bootstraps a platform.Container wired with every
// dependency this service needs. Today that is just config + logger +
// Handler; the sign-in flow lands in a subsequent commit and registers
// the identity-service client and the auth-server /internal/issue-code
// client on top.
func New(ctx context.Context, cfg *config.Config, logger logging.Logger) (*platform.Container, error) {
	if cfg == nil {
		return nil, apperrors.New(apperrors.ErrCodeInternal, "config is required")
	}
	if logger == nil {
		return nil, apperrors.New(apperrors.ErrCodeInternal, "logger is required")
	}

	c := platform.New()
	platform.Register(c, func(_ context.Context, _ *platform.Container) (*config.Config, error) {
		return cfg, nil
	})
	platform.Register(c, func(_ context.Context, _ *platform.Container) (logging.Logger, error) {
		return logger, nil
	})
	platform.Register(c, httpClientProvider)
	platform.Register(c, auditEmitterProvider)
	platform.Register(c, userAuthenticatorProvider)
	platform.Register(c, userRegistrarProvider)
	platform.Register(c, passwordResetterProvider)
	platform.Register(c, authCodeIssuerProvider)
	platform.Register(c, deviceDeciderProvider)
	platform.Register(c, billingClientProvider)
	platform.Register(c, seatListerProvider)
	platform.Register(c, activeAccountStoreProvider)
	platform.Register(c, planActivatorProvider)
	platform.Register(c, stripeOwnerProvider)
	platform.Register(c, portalTokenSourceProvider)
	platform.Register(c, cutlineProvisionerProvider)
	platform.Register(c, holocronProvisionerProvider)
	platform.Register(c, entitlementsProvisionerProvider)
	platform.Register(c, bundlePricesProvider)
	platform.Register(c, portalCatalogProvider)
	platform.Register(c, pendingStoreProvider)
	platform.Register(c, subscriptionStoreProvider)
	platform.Register(c, dispatcherProvider)
	platform.Register(c, forwarderDispatcherProvider)
	platform.Register(c, aggregatorProvider)
	platform.Register(c, stripeWebhookHandlerProvider)
	platform.Register(c, usageReaderProvider)
	platform.Register(c, handlerProvider)

	if err := c.Bootstrap(ctx); err != nil {
		return nil, fmt.Errorf("bootstrapping container: %w", err)
	}
	return c, nil
}

func handlerProvider(ctx context.Context, c *platform.Container) (*inboundhttp.Handler, error) {
	logger := platform.MustResolve[logging.Logger](ctx, c)
	userAuth, _ := platform.Resolve[ports.UserAuthenticator](ctx, c)
	codeIssuer, _ := platform.Resolve[ports.AuthCodeIssuer](ctx, c)
	emitter := platform.MustResolve[audit.Emitter](ctx, c)
	cfg := platform.MustResolve[*config.Config](ctx, c)
	billing, _ := platform.Resolve[ports.BillingClient](ctx, c)
	deviceDecider, _ := platform.Resolve[ports.DeviceDecider](ctx, c)
	seats, _ := platform.Resolve[ports.SeatLister](ctx, c)
	activeAccount, _ := platform.Resolve[ports.ActiveAccountStore](ctx, c)
	registrar, _ := platform.Resolve[ports.UserRegistrar](ctx, c)
	passwordReset, _ := platform.Resolve[ports.PasswordResetter](ctx, c)
	planActivator, _ := platform.Resolve[ports.AccountPlanActivator](ctx, c)
	aggregator, _ := platform.Resolve[*checkout.Aggregator](ctx, c)
	portalCatalog, _ := platform.Resolve[*inboundhttp.PortalCatalog](ctx, c)
	usageReader, _ := platform.Resolve[ports.UsageReader](ctx, c)
	h := inboundhttp.NewHandler(userAuth, codeIssuer, logger).
		WithAudit(emitter, "login-ui").
		WithDeviceDecider(deviceDecider).
		WithRegistrar(registrar).
		WithPasswordReset(passwordReset).
		WithClientIPHeader(cfg.Server.ClientIPHeader).
		WithAllowedReturnHosts(cfg.Billing.AllowedReturnHosts)
	h = applyOptionalHandlerDeps(h, handlerOptionalDeps{
		billing:       billing,
		billingCfg:    cfg.Billing,
		planActivator: planActivator,
		aggregator:    aggregator,
		portalCatalog: portalCatalog,
		usageReader:   usageReader,
		seats:         seats,
		activeAccount: activeAccount,
	})
	return h, nil
}

// handlerOptionalDeps groups the optional-dep slots on *Handler so
// applyOptionalHandlerDeps can thread them through the chain setters
// without exploding handlerProvider's gocyclo budget. Each field maps
// 1:1 to a With* setter; a nil slot leaves the handler untouched and
// the owning route degrades to 503 per the documented posture.
type handlerOptionalDeps struct {
	billing       ports.BillingClient
	billingCfg    config.BillingConfig
	planActivator ports.AccountPlanActivator
	aggregator    *checkout.Aggregator
	portalCatalog *inboundhttp.PortalCatalog
	usageReader   ports.UsageReader
	seats         ports.SeatLister
	activeAccount ports.ActiveAccountStore
}

// applyOptionalHandlerDeps threads every optional dependency through
// the handler's chain setters. Extracted from handlerProvider so each
// new optional port costs one field + one if, not another branch on
// the provider's gocyclo budget.
func applyOptionalHandlerDeps(h *inboundhttp.Handler, deps handlerOptionalDeps) *inboundhttp.Handler {
	h = applyBillingHandlerDeps(h, deps)
	h = applyPortalHandlerDeps(h, deps)
	// Both ports must resolve to enable the E7-S3d switcher; unwiring
	// either surfaces as a 503 on /accounts.
	if deps.seats != nil && deps.activeAccount != nil {
		h = h.WithAccounts(deps.seats, deps.activeAccount)
	}
	return h
}

// applyBillingHandlerDeps wires the Lago-era billing + plan-activator
// slots. Split from applyOptionalHandlerDeps so each helper stays flat
// on gocyclo even as new optional ports land.
func applyBillingHandlerDeps(h *inboundhttp.Handler, deps handlerOptionalDeps) *inboundhttp.Handler {
	if deps.billing != nil {
		h = h.WithBilling(deps.billing, deps.billingCfg.SuccessURL, deps.billingCfg.CancelURL)
	}
	if deps.planActivator != nil {
		h = h.WithPlanActivator(deps.planActivator)
	}
	return h
}

// applyPortalHandlerDeps wires the ADR-0033 portal-era slots
// (aggregator, catalog, usage reader). Mirrors applyBillingHandlerDeps.
func applyPortalHandlerDeps(h *inboundhttp.Handler, deps handlerOptionalDeps) *inboundhttp.Handler {
	if deps.aggregator != nil {
		h = h.WithPortalAggregator(deps.aggregator)
	}
	if deps.portalCatalog != nil {
		h = h.WithPortalCatalog(deps.portalCatalog)
	}
	if deps.usageReader != nil {
		h = h.WithUsageReader(deps.usageReader)
	}
	return h
}

// seatListerProvider wires the entitlements-service adapter for the
// E7-S3d account switcher when LOGIN_UI_ENTITLEMENTS_SERVICE_URL is
// set. Nil-resolves otherwise — the switcher route then serves 503.
func seatListerProvider(ctx context.Context, c *platform.Container) (ports.SeatLister, error) {
	cfg := platform.MustResolve[*config.Config](ctx, c)
	if cfg.EntitlementsService.URL == "" {
		return nil, nil //nolint:nilnil // documented degradation path
	}
	httpClient := platform.MustResolve[*http.Client](ctx, c)
	return entitlementsservice.NewSeatLister(cfg.EntitlementsService.URL, httpClient), nil
}

// planActivatorProvider wires the entitlements-service adapter behind
// the E5-S2 plan-provisioning composite. Reuses the same
// LOGIN_UI_ENTITLEMENTS_SERVICE_URL knob the seat lister already reads,
// so a single env var toggles both /accounts and the checkout composite.
// Nil-resolves otherwise; CheckoutPost then falls back to the pre-E5-S2
// direct-to-Stripe path so unwired deployments keep working.
func planActivatorProvider(ctx context.Context, c *platform.Container) (ports.AccountPlanActivator, error) {
	cfg := platform.MustResolve[*config.Config](ctx, c)
	if cfg.EntitlementsService.URL == "" {
		return nil, nil //nolint:nilnil // documented degradation path
	}
	httpClient := platform.MustResolve[*http.Client](ctx, c)
	return entitlementsservice.NewPlanActivator(cfg.EntitlementsService.URL, httpClient), nil
}

// activeAccountStoreProvider wires identity-service's active-account
// read/write adapter (E7-S3a) when LOGIN_UI_IDENTITY_SERVICE_URL is
// set — the same env var userAuthenticatorProvider consumes. Nil-
// resolves otherwise; combined with seatListerProvider a nil here
// disables the switcher route entirely.
func activeAccountStoreProvider(ctx context.Context, c *platform.Container) (ports.ActiveAccountStore, error) {
	cfg := platform.MustResolve[*config.Config](ctx, c)
	if cfg.IdentityService.URL == "" {
		return nil, nil //nolint:nilnil // documented degradation path
	}
	httpClient := platform.MustResolve[*http.Client](ctx, c)
	return identityservice.NewActiveAccountStore(cfg.IdentityService.URL, httpClient), nil
}

// deviceDeciderProvider wires the auth-server /internal/device/decision
// adapter (ADR-0022) when both LOGIN_UI_AUTH_SERVER_URL and
// LOGIN_UI_AUTH_SERVER_SERVICE_TOKEN are set — the same two settings
// authCodeIssuerProvider already requires, since both endpoints share the
// same shared-secret authentication. A missing service token is treated
// the same as a missing URL: the adapter is not wired and /device
// degrades to 503.
func deviceDeciderProvider(ctx context.Context, c *platform.Container) (ports.DeviceDecider, error) {
	cfg := platform.MustResolve[*config.Config](ctx, c)
	if cfg.AuthServer.URL == "" || cfg.AuthServer.ServiceToken == "" {
		return nil, nil //nolint:nilnil // documented degradation path
	}
	httpClient := platform.MustResolve[*http.Client](ctx, c)
	return authserver.NewDeviceDecisionClient(cfg.AuthServer.URL, cfg.AuthServer.ServiceToken, httpClient), nil
}

// billingClientProvider wires the Lago billing client when
// LOGIN_UI_BILLING_LAGO_URL is set. When unset (or when the API key is
// missing) the provider returns (nil, nil) — the platform container
// resolves the nil interface and the billing routes degrade to 503. This
// is the documented degradation path for environments that have not yet
// stood up Lago.
func billingClientProvider(ctx context.Context, c *platform.Container) (ports.BillingClient, error) {
	cfg := platform.MustResolve[*config.Config](ctx, c)
	if cfg.Billing.LagoURL == "" || cfg.Billing.LagoAPIKey == "" {
		return nil, nil //nolint:nilnil // documented degradation path
	}
	httpClient := platform.MustResolve[*http.Client](ctx, c)
	return lago.New(cfg.Billing.LagoURL, cfg.Billing.LagoAPIKey, httpClient), nil
}

// usageReaderProvider wires the Lago usage reader (ADR-0033 Phase 2)
// behind the /portal/dashboard route. Shares the same Lago knobs as
// billingClientProvider — when either is unset the dashboard degrades
// to 503, matching every other optional-dep gate.
func usageReaderProvider(ctx context.Context, c *platform.Container) (ports.UsageReader, error) {
	cfg := platform.MustResolve[*config.Config](ctx, c)
	if cfg.Billing.LagoURL == "" || cfg.Billing.LagoAPIKey == "" {
		return nil, nil //nolint:nilnil // documented degradation path
	}
	httpClient := platform.MustResolve[*http.Client](ctx, c)
	return lago.New(cfg.Billing.LagoURL, cfg.Billing.LagoAPIKey, httpClient), nil
}

// auditEmitterProvider builds the audit.Emitter per ADR-0018 + ADR-0019.
// When LOGIN_UI_AUDIT_DURABLE_DSN is set the emitter writes through a
// Postgres durable sink in addition to the best-effort stderr sink, and
// the returned pool is registered as an OnClose hook for graceful
// shutdown.
func auditEmitterProvider(ctx context.Context, c *platform.Container) (audit.Emitter, error) {
	cfg := platform.MustResolve[*config.Config](ctx, c)
	log := platform.MustResolve[logging.Logger](ctx, c)
	wiring, err := observability.NewAuditEmitter(ctx, cfg, log)
	if err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	if wiring.Pool != nil {
		pool := wiring.Pool
		c.OnClose("audit-durable", func(_ context.Context) error {
			pool.Close()
			return nil
		})
	}
	return wiring.Emitter, nil
}

// httpClientProvider returns a single *http.Client shared by every outbound
// adapter. 10s timeout matches every other service in the platform — long
// enough for an upstream cold start, short enough that a stuck dependency
// surfaces as a sign-in failure rather than a hung request.
//
// The transport is wrapped with otelhttp.NewTransport so every outbound
// request becomes a client span and carries the W3C traceparent header.
// login-ui fans out to identity-service (sign-in verification), auth-server
// (/internal/issue-code), and Lago (which in turn drives Stripe Checkout /
// Customer Portal) — wrapping the shared transport propagates traceparent
// to all three downstreams in one shot. The wrapper is inert when tracing
// is disabled (no spans emitted) but header propagation still runs, which
// is the correct behaviour for a no-op TracerProvider.
func httpClientProvider(context.Context, *platform.Container) (*http.Client, error) {
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: otelhttp.NewTransport(outboundTransport()),
	}, nil
}

// userAuthenticatorProvider wires the identity-service adapter when
// LOGIN_UI_IDENTITY_SERVICE_URL is set. When unset the provider returns
// (nil, nil) — the platform container resolves the nil interface and the
// handler degrades to 503. This lets local development run without
// identity-service.
func userAuthenticatorProvider(ctx context.Context, c *platform.Container) (ports.UserAuthenticator, error) {
	cfg := platform.MustResolve[*config.Config](ctx, c)
	if cfg.IdentityService.URL == "" {
		return nil, nil //nolint:nilnil // documented degradation path
	}
	httpClient := platform.MustResolve[*http.Client](ctx, c)
	return identityservice.NewAuthenticator(cfg.IdentityService.URL, httpClient), nil
}

// userRegistrarProvider wires the identity-service sign-up adapter
// (E5-S1) when LOGIN_UI_IDENTITY_SERVICE_URL is set — same env var
// userAuthenticatorProvider consumes. Nil-resolves otherwise so the
// /sign-up routes degrade to 503, matching every other outbound-dep
// gate in this service.
func userRegistrarProvider(ctx context.Context, c *platform.Container) (ports.UserRegistrar, error) {
	cfg := platform.MustResolve[*config.Config](ctx, c)
	if cfg.IdentityService.URL == "" {
		return nil, nil //nolint:nilnil // documented degradation path
	}
	httpClient := platform.MustResolve[*http.Client](ctx, c)
	return identityservice.NewRegistrar(cfg.IdentityService.URL, httpClient), nil
}

// passwordResetterProvider wires the identity-service password-reset adapter
// when LOGIN_UI_IDENTITY_SERVICE_URL is set — the same env var the
// authenticator and registrar consume. Nil-resolves otherwise so
// /forgot-password and /reset-password degrade to 503 and the sign-in page
// hides its "Forgot your password?" link.
func passwordResetterProvider(ctx context.Context, c *platform.Container) (ports.PasswordResetter, error) {
	cfg := platform.MustResolve[*config.Config](ctx, c)
	if cfg.IdentityService.URL == "" {
		return nil, nil //nolint:nilnil // documented degradation path
	}
	httpClient := platform.MustResolve[*http.Client](ctx, c)
	return identityservice.NewPasswordResetter(cfg.IdentityService.URL, httpClient), nil
}

// authCodeIssuerProvider wires the auth-server /internal/issue-code adapter
// when both LOGIN_UI_AUTH_SERVER_URL and LOGIN_UI_AUTH_SERVER_SERVICE_TOKEN
// are set. A missing service token is treated the same as a missing URL:
// the adapter is not wired and the handler degrades to 503.
func authCodeIssuerProvider(ctx context.Context, c *platform.Container) (ports.AuthCodeIssuer, error) {
	cfg := platform.MustResolve[*config.Config](ctx, c)
	if cfg.AuthServer.URL == "" || cfg.AuthServer.ServiceToken == "" {
		return nil, nil //nolint:nilnil // documented degradation path
	}
	httpClient := platform.MustResolve[*http.Client](ctx, c)
	return authserver.NewIssueCodeClient(cfg.AuthServer.URL, cfg.AuthServer.ServiceToken, httpClient), nil
}
