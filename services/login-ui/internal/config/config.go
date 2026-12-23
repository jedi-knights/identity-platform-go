// Package config loads the login-ui service's runtime configuration via
// viper. Every variable is namespaced under LOGIN_UI_ at the env layer; the
// in-process mapping uses dotted keys (e.g. LOGIN_UI_SERVER_PORT →
// server.port) so the YAML form lines up with environment overrides.
package config

import (
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/viper"
)

// Config is the root of the login-ui configuration tree.
type Config struct {
	Server              ServerConfig              `mapstructure:"server"`
	Log                 LogConfig                 `mapstructure:"log"`
	AuthServer          AuthServerConfig          `mapstructure:"auth_server"`
	IdentityService     IdentityServiceConfig     `mapstructure:"identity_service"`
	EntitlementsService EntitlementsServiceConfig `mapstructure:"entitlements_service"`
	Audit               AuditConfig               `mapstructure:"audit"`
	Billing             BillingConfig             `mapstructure:"billing"`
	Portal              PortalConfig              `mapstructure:"portal"`
	Tracing             TracingConfig             `mapstructure:"tracing"`
	Metrics             MetricsConfig             `mapstructure:"metrics"`
}

// PortalConfig holds the ADR-0033 federated-portal wiring. Every
// field is optional — when any required knob (Stripe keys, bundle
// prices) is unset, the portal routes degrade to 503 and the legacy
// single-plan /billing/checkout path keeps working.
type PortalConfig struct {
	// BasePath is the URL prefix every login-ui route lives under
	// when the apex path mount is active. Empty default ("") preserves
	// the pre-apex-mount behavior — every template href and generated
	// URL is unchanged. At apex cutover flip to "/portal" so routes
	// become "/portal/sign-in", "/portal/billing/plans", etc. Threaded
	// through the template funcmap, the Go URL builders
	// (plansRedirectURL, billingPortalHref), the reset-challenge
	// cookie Path, and an http.StripPrefix wrap at the composition
	// root. Sourced from LOGIN_UI_PORTAL_BASE_PATH.
	//
	// See jedi-knights/architecture docs/portal-on-apex.md for the
	// Phase 1 trajectory this field implements.
	BasePath string `mapstructure:"base_path"`

	// StripeSecretKey is the sk_... secret used to open Checkout
	// Sessions. Required to enable the portal; empty = portal
	// degrades to 503. Sourced from LOGIN_UI_PORTAL_STRIPE_SECRET_KEY.
	StripeSecretKey string `mapstructure:"stripe_secret_key"`

	// StripeWebhookSecret is the whsec_... value used to verify
	// Stripe-Signature headers on incoming webhook deliveries.
	// Required to enable /stripe/webhook; empty = the route is not
	// registered. Sourced from LOGIN_UI_PORTAL_STRIPE_WEBHOOK_SECRET.
	StripeWebhookSecret string `mapstructure:"stripe_webhook_secret"`

	// CutlineURL is the base URL for cutline's /internal/provision
	// endpoint (ADR-0005). Empty = cutline bundles cannot be
	// dispatched and the aggregator refuses the checkout with
	// BadRequest. Sourced from LOGIN_UI_PORTAL_CUTLINE_URL.
	CutlineURL string `mapstructure:"cutline_url"`

	// HolocronURL is the base URL for holocron's /internal/provision
	// endpoint (ADR-0006). Empty = holocron bundles cannot be
	// dispatched and the aggregator refuses the checkout with
	// BadRequest. Sourced from LOGIN_UI_PORTAL_HOLOCRON_URL.
	HolocronURL string `mapstructure:"holocron_url"`

	// BundlePricesJSON is a JSON object mapping bundle_id to Stripe
	// price_id. Sourced from LOGIN_UI_PORTAL_BUNDLE_PRICES_JSON.
	// Example:
	//
	//   {"cutline-tier-2":"price_abc","holocron-starter":"price_def"}
	//
	// Env override is preferred over YAML because viper's AutomaticEnv
	// does not map a single env var to a nested map[string]string.
	// Parsed in the composition root; malformed JSON fails startup.
	BundlePricesJSON string `mapstructure:"bundle_prices_json"`

	// AuthTokenURL is the auth-server /oauth/token endpoint login-ui
	// hits with client_credentials to mint the portal:provision-scoped
	// bearer token every fan-out call carries. Sourced from
	// LOGIN_UI_PORTAL_AUTH_TOKEN_URL. Empty = the portal fan-out
	// http.Client is not built and cutline / holocron providers nil-
	// resolve, matching the 503 degradation posture for every other
	// optional portal dep.
	//
	// Convention: 6PN internal URL
	// (e.g. http://jk-auth-server.internal:8080/oauth/token) so the
	// token-mint hop stays on the private network. A public URL also
	// works (auth-server exposes /oauth/token through the gateway) but
	// adds latency on every cache-miss refresh.
	AuthTokenURL string `mapstructure:"auth_token_url"`

	// AuthClientID identifies login-ui as a registered OAuth client on
	// auth-server. Required when AuthTokenURL is set. Sourced from
	// LOGIN_UI_PORTAL_AUTH_CLIENT_ID. Registered via
	// client-registry-service with scope `portal:provision` (operator
	// runbook §12 pattern).
	AuthClientID string `mapstructure:"auth_client_id"`

	// AuthClientSecret is the HMAC secret issued at client registration
	// time. Required when AuthTokenURL is set. Sourced from
	// LOGIN_UI_PORTAL_AUTH_CLIENT_SECRET. Treat as a credential — never
	// log, never surface in error messages.
	AuthClientSecret string `mapstructure:"auth_client_secret"`

	// AuthAudience is the `aud` claim that gets baked into the minted
	// token via the OAuth 2.0 `resource` parameter (RFC 8707). cutline
	// and holocron each verify incoming tokens against their own
	// `*_AUDIENCE` env; the value here must match both backends'
	// configured audience exactly. Sourced from
	// LOGIN_UI_PORTAL_AUTH_AUDIENCE. Empty = the composition root falls
	// back to a single shared default audience (`jedi-knights-portal`)
	// that both backends must also use. Set explicitly when the
	// deployment uses a different shared string or a per-backend
	// audience scheme.
	AuthAudience string `mapstructure:"auth_audience"`

	// CatalogJSON is a JSON document describing the service catalog
	// the /portal/plans page renders. Shape:
	//
	//   {
	//     "services": [
	//       {
	//         "service_id":   "cutline",
	//         "display_name": "Cutline Sports Data",
	//         "description":  "Standings, scores, rosters.",
	//         "bundles": [
	//           {"bundle_id":"cutline-tier-2","name":"Cutline Tier 2",
	//            "description":"Developer tier","display_price":"$29/mo"}
	//         ]
	//       }
	//     ]
	//   }
	//
	// Sourced from LOGIN_UI_PORTAL_CATALOG_JSON. Empty leaves the
	// /portal/plans route unregistered (same pattern as every other
	// optional portal dep). Parsed in the composition root — malformed
	// JSON fails startup loudly.
	//
	// The bundle_id values referenced here are keys into
	// BundlePricesJSON. The composition root does NOT validate that
	// correspondence today (operator could seed a bundle_id in the
	// catalog with no matching price); the /portal/checkout handler
	// would surface the mismatch as a 400 at checkout time.
	CatalogJSON string `mapstructure:"catalog_json"`
}

// MetricsConfig configures the Prometheus scrape listener started alongside the
// main server.
type MetricsConfig struct {
	// Addr is the listen address. Empty selects the fleet default (:9464), which
	// every fly.<svc>.toml [metrics] section assumes. Override when running several
	// services directly on one host so their scrape ports do not collide.
	Addr string `mapstructure:"addr"` // LOGIN_UI_METRICS_ADDR
}

// TracingConfig configures the OpenTelemetry SDK bootstrap (ADR-0014 /
// portfolio observability roadmap). Every field is optional; missing
// values fall back to OTEL_* environment variables and ultimately to a
// stdout exporter so traces are visible during local development without
// a collector.
//
// Enabled controls whether the SDK is bootstrapped at all. When false
// the global TracerProvider stays as the no-op default and outbound
// otelhttp wrappers emit no spans — but the inbound otelhttp.NewHandler
// wrapper and the outbound otelhttp.NewTransport wrappers stay in the
// chain so flipping the flag at deploy time turns tracing on without
// code changes.
//
// login-ui is the multi-target hop in the trace graph: every sign-in
// fans out to identity-service and auth-server, and every billing call
// fans out to Lago (which talks to Stripe). Wrapping the shared
// http.Client transport with otelhttp.NewTransport is what makes the
// W3C traceparent header propagate to all four downstreams.
type TracingConfig struct {
	// Enabled toggles OTel bootstrap. Sourced from LOGIN_UI_TRACING_ENABLED.
	// Default false — opt-in until every dependent service ships the
	// same bootstrap and a collector is available.
	Enabled bool `mapstructure:"enabled"`

	// ServiceVersion is reported as the service.version resource
	// attribute. Sourced from LOGIN_UI_TRACING_SERVICE_VERSION; when empty
	// OTEL_SERVICE_VERSION is consulted.
	ServiceVersion string `mapstructure:"service_version"`

	// ExporterEndpoint overrides the OTLP endpoint. Empty defers to
	// OTEL_EXPORTER_OTLP_ENDPOINT; when that is also empty the SDK
	// falls back to a stdout exporter.
	ExporterEndpoint string `mapstructure:"exporter_endpoint"`

	// ExporterProtocol selects the OTLP transport ("grpc" or "http").
	// Empty defers to OTEL_EXPORTER_OTLP_PROTOCOL; default grpc.
	ExporterProtocol string `mapstructure:"exporter_protocol"`

	// ExporterInsecure disables TLS on the OTLP gRPC endpoint.
	ExporterInsecure bool `mapstructure:"exporter_insecure"`

	// SamplerRatio sets the head-based sampler ratio. Zero falls back
	// to 1 (sample every root span) inside the SDK; 0.1 keeps 10% of
	// traces.
	SamplerRatio float64 `mapstructure:"sampler_ratio"`
}

// BillingConfig configures the Lago billing client and the Stripe
// Checkout return URLs (ADR-0019). All fields are optional — when URL
// is empty the billing routes degrade to 503 and sign-in continues to
// work.
type BillingConfig struct {
	// LagoURL is the Lago API root (e.g. http://lago-api.internal).
	// Sourced from LOGIN_UI_BILLING_LAGO_URL. Empty disables billing.
	LagoURL string `mapstructure:"lago_url"`

	// LagoAPIKey authenticates Lago API calls. Sourced from
	// LOGIN_UI_BILLING_LAGO_API_KEY. Required when LagoURL is set.
	LagoAPIKey string `mapstructure:"lago_api_key"`

	// SuccessURL is where Stripe sends the user after Checkout completes.
	// Sourced from LOGIN_UI_BILLING_SUCCESS_URL.
	SuccessURL string `mapstructure:"success_url"`

	// CancelURL is where Stripe sends the user when they abandon Checkout.
	// Sourced from LOGIN_UI_BILLING_CANCEL_URL.
	CancelURL string `mapstructure:"cancel_url"`

	// AllowedReturnHosts is the comma-separated list of hostnames that
	// the E5-S4 return_to URL may target. Sourced from
	// LOGIN_UI_BILLING_ALLOWED_RETURN_HOSTS (e.g.
	// "touchline.example.com,scout-sleuth.example.com"). Any return_to
	// whose host is not in this list is rejected and the free/paid
	// completion path falls back to SuccessURL. Empty list = no
	// external redirects are permitted; SuccessURL is always used.
	//
	// Matched case-insensitively on host only (scheme and path
	// invariants are enforced separately in the URL validator). This is
	// the open-redirect defence per OWASP A01:2025.
	AllowedReturnHosts string `mapstructure:"allowed_return_hosts"`
}

// AuditConfig configures the agent-audit emitter (ADR-0018 / ADR-0019).
// The emitter is always wired with the best-effort stderr JSON sink;
// the durable Postgres sink is added when DurableDSN is set.
type AuditConfig struct {
	// DurableDSN is the Postgres connection string for the
	// at-least-once durable audit sink. When empty, audit emission
	// is best-effort (stderr only).
	DurableDSN string `mapstructure:"durable_dsn"` // LOGIN_UI_AUDIT_DURABLE_DSN

	// SkipMigration disables the CREATE TABLE IF NOT EXISTS call at
	// startup. Default false.
	SkipMigration bool `mapstructure:"skip_migration"` // LOGIN_UI_AUDIT_SKIP_MIGRATION
}

// ServerConfig holds HTTP server binding configuration.
type ServerConfig struct {
	Host string `mapstructure:"host"`
	Port int    `mapstructure:"port"`
	// ClientIPHeader names a header an edge proxy sets to the real client IP
	// (Fly: "Fly-Client-IP"). It is forwarded to identity-service for per-user
	// rate limiting. Leave empty unless that proxy overwrites the header, or
	// callers could spoof it. LOGIN_UI_SERVER_CLIENT_IP_HEADER.
	ClientIPHeader string `mapstructure:"client_ip_header"`

	// SessionCookieDomain stamps the Domain attribute on cookies that
	// need to be readable across the apex (reset-challenge today,
	// future session cookies). Empty = browser default (origin-scoped),
	// which is correct under the standalone jk-login-ui.fly.dev deploy.
	// At apex cutover flip to "jedi-knights.tech" so the portal's
	// cookies work under the gateway path mount. Sourced from
	// LOGIN_UI_SERVER_SESSION_COOKIE_DOMAIN.
	SessionCookieDomain string `mapstructure:"session_cookie_domain"`
}

// LogConfig holds structured logging configuration.
type LogConfig struct {
	Level       string `mapstructure:"level"`
	Format      string `mapstructure:"format"`
	Environment string `mapstructure:"environment"`
}

// AuthServerConfig holds settings for the inter-service call that login-ui
// makes to auth-server's /internal/issue-code after a successful sign-in.
// The ServiceToken is shared between the two services — see
// AUTH_LOGIN_UI_SERVICE_TOKEN on auth-server.
type AuthServerConfig struct {
	URL          string `mapstructure:"url"`           // LOGIN_UI_AUTH_SERVER_URL — e.g. http://auth-server:8080
	ServiceToken string `mapstructure:"service_token"` // LOGIN_UI_AUTH_SERVER_SERVICE_TOKEN
}

// IdentityServiceConfig holds the URL login-ui calls for credential
// verification (/auth/login) on identity-service.
type IdentityServiceConfig struct {
	URL string `mapstructure:"url"` // LOGIN_UI_IDENTITY_SERVICE_URL
}

// EntitlementsServiceConfig holds the URL login-ui calls for the
// account switcher (E7-S3d) via entitlements-service's
// GET /users/{user_id}/seats endpoint. Empty disables the switcher
// route — /accounts then serves 503, matching how billing routes
// degrade when Lago is unwired.
type EntitlementsServiceConfig struct {
	URL string `mapstructure:"url"` // LOGIN_UI_ENTITLEMENTS_SERVICE_URL
}

// Load reads configuration from environment variables (LOGIN_UI_*) and
// the optional config.yaml file in the working directory. Returns the
// populated Config or an error if the YAML file is present but malformed.
// Missing optional values fall back to the defaults declared inline.
func Load() (*Config, error) {
	v := viper.New()

	v.SetDefault("server.host", "0.0.0.0")
	v.SetDefault("server.port", 8087)
	v.SetDefault("server.client_ip_header", "")
	v.SetDefault("server.session_cookie_domain", "")
	v.SetDefault("log.level", "info")
	v.SetDefault("log.format", "json")
	v.SetDefault("log.environment", "development")
	v.SetDefault("auth_server.url", "")
	v.SetDefault("auth_server.service_token", "")
	v.SetDefault("identity_service.url", "")
	v.SetDefault("entitlements_service.url", "")
	v.SetDefault("audit.durable_dsn", "")
	v.SetDefault("audit.skip_migration", false)
	v.SetDefault("billing.lago_url", "")
	v.SetDefault("billing.lago_api_key", "")
	v.SetDefault("billing.success_url", "")
	v.SetDefault("billing.cancel_url", "")
	v.SetDefault("billing.allowed_return_hosts", "")
	v.SetDefault("portal.base_path", "")
	v.SetDefault("portal.stripe_secret_key", "")
	v.SetDefault("portal.stripe_webhook_secret", "")
	v.SetDefault("portal.cutline_url", "")
	v.SetDefault("portal.holocron_url", "")
	v.SetDefault("portal.bundle_prices_json", "")
	v.SetDefault("portal.catalog_json", "")
	v.SetDefault("portal.auth_token_url", "")
	v.SetDefault("portal.auth_client_id", "")
	v.SetDefault("portal.auth_client_secret", "")
	v.SetDefault("portal.auth_audience", "")
	v.SetDefault("tracing.enabled", false)
	v.SetDefault("tracing.service_version", "")
	v.SetDefault("tracing.exporter_endpoint", "")
	v.SetDefault("tracing.exporter_protocol", "")
	v.SetDefault("tracing.exporter_insecure", false)
	v.SetDefault("tracing.sampler_ratio", 0.0)
	v.SetDefault("metrics.addr", "") // empty: fleet default :9464

	v.SetConfigName("config")
	v.SetConfigType("yaml")
	v.AddConfigPath(".")
	v.AddConfigPath("./config")

	v.SetEnvPrefix("LOGIN_UI")
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	v.AutomaticEnv()

	if err := v.ReadInConfig(); err != nil {
		var notFound viper.ConfigFileNotFoundError
		if !errors.As(err, &notFound) {
			return nil, fmt.Errorf("reading config: %w", err)
		}
	}

	var cfg Config
	if err := v.Unmarshal(&cfg); err != nil {
		return nil, fmt.Errorf("unmarshalling config: %w", err)
	}
	return &cfg, nil
}
