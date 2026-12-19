// portal.go wires the ADR-0033 federated-portal container
// providers: Stripe subscription owner, per-backend
// ServiceProvisioner adapters, the dispatcher, the pending-sessions
// store, the aggregator, and the Stripe webhook handler.
//
// Each provider is independently gated — when any required knob is
// unset the dependent provider nil-resolves and the portal routes
// degrade to 503, matching the degradation posture of every other
// outbound-dep gate in this container.
package container

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/jedi-knights/go-logging/pkg/logging"
	platform "github.com/jedi-knights/go-platform/container"

	inboundhttp "github.com/ocrosby/identity-platform-go/services/login-ui/internal/adapters/inbound/http"
	stripewebhook "github.com/ocrosby/identity-platform-go/services/login-ui/internal/adapters/inbound/stripewebhook"
	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/adapters/outbound/cutlineservice"
	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/adapters/outbound/entitlementsservice"
	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/adapters/outbound/holocronservice"
	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/adapters/outbound/portalauth"
	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/adapters/outbound/stripecheckout"
	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/config"
	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/ports"
	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/usecase/checkout"
)

// BundleDispatchPrefix maps a bundle-id prefix to the ServiceID of
// the provisioner that handles it. ADR-0033 §2 names three prefixes;
// the entitlements bridge is the catch-all for OAuth and MCP
// bundles (both are catalog rows in entitlements-service).
var BundleDispatchPrefix = map[string]string{
	"cutline-":  cutlineservice.ServiceID,
	"holocron-": holocronservice.ServiceID,
}

// stripeOwnerProvider wires the real Stripe adapter when
// LOGIN_UI_PORTAL_STRIPE_SECRET_KEY is set. Nil-resolves otherwise,
// which cascades through to aggregatorProvider — portal routes
// degrade to 503.
func stripeOwnerProvider(ctx context.Context, c *platform.Container) (ports.StripeSubscriptionOwner, error) {
	cfg := platform.MustResolve[*config.Config](ctx, c)
	if cfg.Portal.StripeSecretKey == "" {
		return nil, nil //nolint:nilnil // documented degradation path
	}
	return stripecheckout.New(cfg.Portal.StripeSecretKey), nil
}

// DefaultPortalAuthAudience is the shared `aud` value login-ui mints
// portal:provision tokens under when LOGIN_UI_PORTAL_AUTH_AUDIENCE is
// unset. Both backends' portalauth middleware (`CUTLINE_PORTAL_AUTH_
// AUDIENCE`, `HOLOCRON_PROVISIONING_AUTH_AUDIENCE`) must verify
// against the same string, so the default is stable and operator-
// visible rather than randomly generated per-deploy.
const DefaultPortalAuthAudience = "jedi-knights-portal"

// portalAuthRequiredScope is the scope string login-ui requests on
// its client_credentials grant. Matches the constant both backends
// expose (cutline/internal/platform/portalauth.RequiredScope and
// holocron/broker/internal/portalauth.RequiredScope) so a drift fails
// the smoke rather than silently granting a weaker token.
const portalAuthRequiredScope = "portal:provision"

// portalTokenSourceProvider wires the OAuth 2.0 client_credentials
// token source login-ui uses to mint the bearer token on cutline +
// holocron portal fan-out calls (closes identity-platform-go #318).
// Nil-resolves when any of the three required envs is unset — the
// cutline + holocron provisioner providers inspect the resolved
// token source and degrade when it's nil, so a half-configured
// deployment serves 503 cleanly rather than minting un-authed POSTs.
func portalTokenSourceProvider(ctx context.Context, c *platform.Container) (*portalauth.TokenSource, error) {
	cfg := platform.MustResolve[*config.Config](ctx, c)
	if cfg.Portal.AuthTokenURL == "" || cfg.Portal.AuthClientID == "" || cfg.Portal.AuthClientSecret == "" {
		return nil, nil //nolint:nilnil // documented degradation path
	}
	audience := cfg.Portal.AuthAudience
	if audience == "" {
		audience = DefaultPortalAuthAudience
	}
	httpClient := platform.MustResolve[*http.Client](ctx, c)
	return portalauth.New(portalauth.Config{
		TokenURL:     cfg.Portal.AuthTokenURL,
		ClientID:     cfg.Portal.AuthClientID,
		ClientSecret: cfg.Portal.AuthClientSecret,
		Scope:        portalAuthRequiredScope,
		Audience:     audience,
		HTTPClient:   httpClient,
	})
}

// cutlineProvisionerProvider wires the cutline /internal/provision
// adapter when LOGIN_UI_PORTAL_CUTLINE_URL is set AND a portal token
// source resolved. Either missing = nil-resolves; dispatcherProvider
// then omits the cutline entry and the aggregator refuses cutline
// bundles with a clear BadRequest. The paired-resolution guard
// prevents shipping an un-authed cutline fan-out (every call would
// 401 once CUTLINE_PORTAL_AUTH_* is wired on the backend).
func cutlineProvisionerProvider(ctx context.Context, c *platform.Container) (*cutlineservice.PlanActivator, error) {
	cfg := platform.MustResolve[*config.Config](ctx, c)
	if cfg.Portal.CutlineURL == "" {
		return nil, nil //nolint:nilnil // documented degradation path
	}
	tokenSource, _ := platform.Resolve[*portalauth.TokenSource](ctx, c)
	if tokenSource == nil {
		return nil, nil //nolint:nilnil // documented degradation path
	}
	baseClient := platform.MustResolve[*http.Client](ctx, c)
	wrapped := portalauth.WrapClient(baseClient, tokenSource)
	return cutlineservice.NewPlanActivator(cfg.Portal.CutlineURL, wrapped), nil
}

// holocronProvisionerProvider wires the holocron /internal/provision
// adapter when LOGIN_UI_PORTAL_HOLOCRON_URL is set AND a portal token
// source resolved. Mirrors cutlineProvisionerProvider's shape — same
// paired-resolution guard, same un-authed-fan-out prevention.
func holocronProvisionerProvider(ctx context.Context, c *platform.Container) (*holocronservice.PlanActivator, error) {
	cfg := platform.MustResolve[*config.Config](ctx, c)
	if cfg.Portal.HolocronURL == "" {
		return nil, nil //nolint:nilnil // documented degradation path
	}
	tokenSource, _ := platform.Resolve[*portalauth.TokenSource](ctx, c)
	if tokenSource == nil {
		return nil, nil //nolint:nilnil // documented degradation path
	}
	baseClient := platform.MustResolve[*http.Client](ctx, c)
	wrapped := portalauth.WrapClient(baseClient, tokenSource)
	return holocronservice.NewPlanActivator(cfg.Portal.HolocronURL, wrapped), nil
}

// entitlementsProvisionerProvider wraps the existing
// entitlementsservice.PlanActivator in a ServiceProvisionerBridge
// so the aggregator can dispatch OAuth / MCP bundles through the
// generic port shape (ADR-0033 §5). Nil-resolves when
// entitlements-service is not wired upstream.
func entitlementsProvisionerProvider(ctx context.Context, c *platform.Container) (*entitlementsservice.ServiceProvisionerBridge, error) {
	cfg := platform.MustResolve[*config.Config](ctx, c)
	if cfg.EntitlementsService.URL == "" {
		return nil, nil //nolint:nilnil // documented degradation path
	}
	httpClient := platform.MustResolve[*http.Client](ctx, c)
	activator := entitlementsservice.NewPlanActivator(cfg.EntitlementsService.URL, httpClient)
	return entitlementsservice.NewServiceProvisionerBridge(activator), nil
}

// bundlePricesProvider parses LOGIN_UI_PORTAL_BUNDLE_PRICES_JSON
// into a BundlePriceMap. Empty JSON yields an empty map, which
// cascades into a 503 on the portal route (aggregatorProvider
// requires a non-empty price map). Malformed JSON fails startup
// loudly — a mis-shaped env var should not silently degrade.
func bundlePricesProvider(ctx context.Context, c *platform.Container) (checkout.BundlePriceMap, error) {
	cfg := platform.MustResolve[*config.Config](ctx, c)
	raw := strings.TrimSpace(cfg.Portal.BundlePricesJSON)
	if raw == "" {
		return nil, nil //nolint:nilnil // documented degradation path
	}
	out := checkout.BundlePriceMap{}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, fmt.Errorf("portal: parse bundle_prices_json: %w", err)
	}
	return out, nil
}

// portalCatalogWire mirrors the JSON shape documented in
// config.PortalConfig.CatalogJSON. Snake-case field tags match the
// operator-facing config convention; the handler consumes the
// decoded typed form.
type portalCatalogWire struct {
	Services []struct {
		ServiceID   string `json:"service_id"`
		DisplayName string `json:"display_name"`
		Description string `json:"description"`
		Bundles     []struct {
			BundleID     string `json:"bundle_id"`
			Name         string `json:"name"`
			Description  string `json:"description"`
			DisplayPrice string `json:"display_price"`
		} `json:"bundles"`
	} `json:"services"`
}

// portalCatalogProvider parses LOGIN_UI_PORTAL_CATALOG_JSON into the
// handler's PortalCatalog shape. Empty JSON nil-resolves — the
// /portal/plans route then serves 503, matching every other
// optional portal dep. Malformed JSON fails startup; a catalog
// that lists bundle_ids with no matching price is NOT rejected
// here (surfaces at checkout time as a 400).
func portalCatalogProvider(ctx context.Context, c *platform.Container) (*inboundhttp.PortalCatalog, error) {
	cfg := platform.MustResolve[*config.Config](ctx, c)
	raw := strings.TrimSpace(cfg.Portal.CatalogJSON)
	if raw == "" {
		return nil, nil //nolint:nilnil // documented degradation path
	}
	var wire portalCatalogWire
	if err := json.Unmarshal([]byte(raw), &wire); err != nil {
		return nil, fmt.Errorf("portal: parse catalog_json: %w", err)
	}
	return buildPortalCatalog(wire), nil
}

// buildPortalCatalog projects the JSON wire shape onto the handler
// types. Split so portalCatalogProvider stays short and the
// projection is unit-testable without env plumbing.
func buildPortalCatalog(wire portalCatalogWire) *inboundhttp.PortalCatalog {
	services := make([]inboundhttp.PortalCatalogService, 0, len(wire.Services))
	for _, s := range wire.Services {
		bundles := make([]inboundhttp.PortalBundle, 0, len(s.Bundles))
		for _, b := range s.Bundles {
			bundles = append(bundles, inboundhttp.PortalBundle{
				BundleID:     b.BundleID,
				Name:         b.Name,
				Description:  b.Description,
				DisplayPrice: b.DisplayPrice,
			})
		}
		services = append(services, inboundhttp.PortalCatalogService{
			ServiceID:   s.ServiceID,
			DisplayName: s.DisplayName,
			Description: s.Description,
			Bundles:     bundles,
		})
	}
	return &inboundhttp.PortalCatalog{Services: services}
}

// pendingStoreProvider wires the in-memory pending-sessions store.
// Always available — the aggregator requires a non-nil store, and
// the memory store is safe for the one-replica login-ui deployment.
// A Redis-backed store is a follow-up when multi-replica demands it.
func pendingStoreProvider(context.Context, *platform.Container) (checkout.PendingSessionsStore, error) {
	return checkout.NewMemoryPendingStore(), nil
}

// dispatcherProvider assembles the bundle_id → ServiceProvisioner
// map from whichever backends resolved. Returns a zero-length
// StaticDispatcher when none resolved — aggregatorProvider then
// nil-resolves because its deps cascade on empty bundle prices +
// no provisioners.
func dispatcherProvider(ctx context.Context, c *platform.Container) (checkout.StaticDispatcher, error) {
	prices, _ := platform.Resolve[checkout.BundlePriceMap](ctx, c)
	if len(prices) == 0 {
		return nil, nil //nolint:nilnil // documented degradation path
	}
	provisioners := map[string]ports.ServiceProvisioner{}
	if adapter, _ := platform.Resolve[*cutlineservice.PlanActivator](ctx, c); adapter != nil {
		provisioners[cutlineservice.ServiceID] = adapter
	}
	if adapter, _ := platform.Resolve[*holocronservice.PlanActivator](ctx, c); adapter != nil {
		provisioners[holocronservice.ServiceID] = adapter
	}
	if adapter, _ := platform.Resolve[*entitlementsservice.ServiceProvisionerBridge](ctx, c); adapter != nil {
		provisioners[entitlementsservice.ServiceID] = adapter
	}
	return buildDispatcher(prices, provisioners), nil
}

// forwarderDispatcherProvider assembles the bundle_id →
// SubscriptionEventForwarder map. The same three adapters satisfy
// both ServiceProvisioner and SubscriptionEventForwarder, so this
// is near-identical to dispatcherProvider and shares the same
// prefix-based routing.
func forwarderDispatcherProvider(ctx context.Context, c *platform.Container) (checkout.StaticForwarderDispatcher, error) {
	prices, _ := platform.Resolve[checkout.BundlePriceMap](ctx, c)
	if len(prices) == 0 {
		return nil, nil //nolint:nilnil // documented degradation path
	}
	forwarders := map[string]ports.SubscriptionEventForwarder{}
	if adapter, _ := platform.Resolve[*cutlineservice.PlanActivator](ctx, c); adapter != nil {
		forwarders[cutlineservice.ServiceID] = adapter
	}
	if adapter, _ := platform.Resolve[*holocronservice.PlanActivator](ctx, c); adapter != nil {
		forwarders[holocronservice.ServiceID] = adapter
	}
	if adapter, _ := platform.Resolve[*entitlementsservice.ServiceProvisionerBridge](ctx, c); adapter != nil {
		forwarders[entitlementsservice.ServiceID] = adapter
	}
	return buildForwarderDispatcher(prices, forwarders), nil
}

// buildForwarderDispatcher mirrors buildDispatcher over the
// SubscriptionEventForwarder map. Separate helper so both
// dispatchers keep single-type maps and the gocyclo budget on each
// stays flat.
func buildForwarderDispatcher(
	prices checkout.BundlePriceMap,
	forwarders map[string]ports.SubscriptionEventForwarder,
) checkout.StaticForwarderDispatcher {
	dispatcher := checkout.StaticForwarderDispatcher{}
	for bundleID := range prices {
		if adapter, ok := forwarders[resolveServiceID(bundleID)]; ok {
			dispatcher[bundleID] = adapter
		}
	}
	return dispatcher
}

// subscriptionStoreProvider wires the in-memory subscription store.
// Always available — the aggregator requires a non-nil store for
// lifecycle fan-out to work.
func subscriptionStoreProvider(context.Context, *platform.Container) (checkout.SubscriptionStore, error) {
	return checkout.NewMemorySubscriptionStore(), nil
}

// buildDispatcher walks every priced bundle and assigns the
// provisioner keyed by its ADR-0033 prefix. Bundles whose target
// provisioner is not wired are silently omitted — OpenCheckout
// will refuse them downstream with a legible BadRequest.
func buildDispatcher(
	prices checkout.BundlePriceMap,
	provisioners map[string]ports.ServiceProvisioner,
) checkout.StaticDispatcher {
	dispatcher := checkout.StaticDispatcher{}
	for bundleID := range prices {
		if adapter, ok := provisioners[resolveServiceID(bundleID)]; ok {
			dispatcher[bundleID] = adapter
		}
	}
	return dispatcher
}

// resolveServiceID picks the ServiceID for bundleID based on the
// ADR-0033 prefix convention (cutline-*, holocron-*); every other
// bundle routes to the entitlements-service bridge.
func resolveServiceID(bundleID string) string {
	for prefix, service := range BundleDispatchPrefix {
		if strings.HasPrefix(bundleID, prefix) {
			return service
		}
	}
	return entitlementsservice.ServiceID
}

// aggregatorProvider wires the ADR-0033 §4 checkout aggregator.
// Requires Stripe owner + prices + dispatcher + forwarder dispatcher
// + pending store + subscription store; any missing dep nil-resolves
// and the portal route serves 503.
func aggregatorProvider(ctx context.Context, c *platform.Container) (*checkout.Aggregator, error) {
	stripe, _ := platform.Resolve[ports.StripeSubscriptionOwner](ctx, c)
	prices, _ := platform.Resolve[checkout.BundlePriceMap](ctx, c)
	dispatcher, _ := platform.Resolve[checkout.StaticDispatcher](ctx, c)
	forwarders, _ := platform.Resolve[checkout.StaticForwarderDispatcher](ctx, c)
	pending, _ := platform.Resolve[checkout.PendingSessionsStore](ctx, c)
	subs, _ := platform.Resolve[checkout.SubscriptionStore](ctx, c)
	if stripe == nil || len(prices) == 0 || len(dispatcher) == 0 ||
		len(forwarders) == 0 || pending == nil || subs == nil {
		return nil, nil //nolint:nilnil // documented degradation path
	}
	return checkout.New(checkout.Config{
		Stripe:        stripe,
		Dispatcher:    dispatcher,
		Forwarders:    forwarders,
		Prices:        prices,
		Pending:       pending,
		Subscriptions: subs,
	}), nil
}

// stripeWebhookHandlerProvider wires the ADR-0033 §4 unified
// webhook listener. Requires aggregator + webhook signing secret;
// nil-resolves otherwise so the /stripe/webhook route is omitted
// from the router. The same aggregator satisfies both the
// Completer and Lifecycle ports.
func stripeWebhookHandlerProvider(ctx context.Context, c *platform.Container) (*stripewebhook.Handler, error) {
	cfg := platform.MustResolve[*config.Config](ctx, c)
	aggregator, _ := platform.Resolve[*checkout.Aggregator](ctx, c)
	if cfg.Portal.StripeWebhookSecret == "" || aggregator == nil {
		return nil, nil //nolint:nilnil // documented degradation path
	}
	logger := platform.MustResolve[logging.Logger](ctx, c)
	return stripewebhook.New(stripewebhook.Config{
		SigningSecret: cfg.Portal.StripeWebhookSecret,
		Completer:     aggregator,
		Lifecycle:     aggregator,
		Logger:        logger,
	}), nil
}
