// Package config holds entitlements-service's Viper-based configuration
// loader. Follows the identity-service pattern — same shape, ENTITLEMENTS_
// env prefix instead of IDENTITY_.
package config

import (
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/viper"
)

// Config holds all entitlements-service configuration.
type Config struct {
	Server   ServerConfig   `mapstructure:"server"`
	Log      LogConfig      `mapstructure:"log"`
	Database DatabaseConfig `mapstructure:"database"`
	Audit    AuditConfig    `mapstructure:"audit"`
	Tracing  TracingConfig  `mapstructure:"tracing"`
	Metrics  MetricsConfig  `mapstructure:"metrics"`
	Invites  InvitesConfig  `mapstructure:"invites"`
	Lago     LagoConfig     `mapstructure:"lago"`
}

// LagoConfig points entitlements-service at the self-hosted Lago
// instance (infra/lago). URL + APIKey both empty = Lago sync not
// wired — EnsureBillingPortal returns 503 so the billing-portal
// endpoint degrades cleanly rather than panicking.
//
// URL is the schemed root with no trailing slash — e.g.
// http://jk-lago-api.internal:3000 on Fly 6PN, or
// http://localhost:3000 via `fly proxy -a jk-lago-api 3000:3000`
// for local development.
type LagoConfig struct {
	URL    string `mapstructure:"url"`     // ENTITLEMENTS_LAGO_URL
	APIKey string `mapstructure:"api_key"` // ENTITLEMENTS_LAGO_API_KEY
	// WebhookSecret is the HMAC-SHA256 key Lago signs webhook payloads
	// with. Must match the "secret" field configured on the
	// corresponding webhook endpoint in Lago's admin UI. Empty =
	// webhook endpoint fails closed with 503 (the service refuses to
	// accept unsigned traffic).
	WebhookSecret string `mapstructure:"webhook_secret"` // ENTITLEMENTS_LAGO_WEBHOOK_SECRET
}

// InvitesConfig configures the E7-S2 invite flow.
//
//   - EmailSender selects the outbound adapter — "stdout" (default)
//     writes each send to stderr as a JSON line; "noop" drops silently.
//   - SignupURLPattern is the URL emailed to invitees; must contain
//     the literal "{{token}}" placeholder which the invite service
//     substitutes with the raw one-time token.
//   - TTLHours is the invite lifetime in hours; defaults to 168
//     (7 days per E7-S2 AC).
type InvitesConfig struct {
	EmailSender      string `mapstructure:"email_sender"`       // ENTITLEMENTS_INVITES_EMAIL_SENDER
	SignupURLPattern string `mapstructure:"signup_url_pattern"` // ENTITLEMENTS_INVITES_SIGNUP_URL_PATTERN
	TTLHours         int    `mapstructure:"ttl_hours"`          // ENTITLEMENTS_INVITES_TTL_HOURS
}

// ServerConfig holds HTTP server binding configuration.
type ServerConfig struct {
	Host string `mapstructure:"host"`
	Port int    `mapstructure:"port"`
}

// LogConfig holds structured logging configuration.
type LogConfig struct {
	Level       string `mapstructure:"level"`
	Format      string `mapstructure:"format"`
	Environment string `mapstructure:"environment"`
}

// DatabaseConfig holds the entitlements Postgres DSN. When URL is empty
// the service falls back to the in-memory repository adapter — fine for
// development, unsafe for anything that must survive a restart.
type DatabaseConfig struct {
	URL string `mapstructure:"url"` // ENTITLEMENTS_DATABASE_URL
}

// AuditConfig configures the agent-audit emitter (ADR-0018 / ADR-0019).
// Mirrors identity-service's AuditConfig — durable Postgres sink added
// on top of the always-on stderr sink when DurableDSN is set.
type AuditConfig struct {
	DurableDSN    string `mapstructure:"durable_dsn"`    // ENTITLEMENTS_AUDIT_DURABLE_DSN
	SkipMigration bool   `mapstructure:"skip_migration"` // ENTITLEMENTS_AUDIT_SKIP_MIGRATION
}

// MetricsConfig configures the Prometheus scrape listener started alongside the
// main server.
type MetricsConfig struct {
	// Addr is the listen address. Empty selects the fleet default (:9464), which
	// every fly.<svc>.toml [metrics] section assumes. Override when running several
	// services directly on one host so their scrape ports do not collide.
	Addr string `mapstructure:"addr"` // ENTITLEMENTS_METRICS_ADDR
}

// TracingConfig configures the OpenTelemetry SDK bootstrap.
type TracingConfig struct {
	Enabled          bool    `mapstructure:"enabled"`           // ENTITLEMENTS_TRACING_ENABLED
	ServiceVersion   string  `mapstructure:"service_version"`   // ENTITLEMENTS_TRACING_SERVICE_VERSION
	ExporterEndpoint string  `mapstructure:"exporter_endpoint"` // ENTITLEMENTS_TRACING_EXPORTER_ENDPOINT
	ExporterProtocol string  `mapstructure:"exporter_protocol"` // ENTITLEMENTS_TRACING_EXPORTER_PROTOCOL
	ExporterInsecure bool    `mapstructure:"exporter_insecure"` // ENTITLEMENTS_TRACING_EXPORTER_INSECURE
	SamplerRatio     float64 `mapstructure:"sampler_ratio"`     // ENTITLEMENTS_TRACING_SAMPLER_RATIO
}

// Load reads config from env / config file (config.yaml in cwd or
// ./config/) and returns a fully-populated Config.
func Load() (*Config, error) {
	v := viper.New()

	v.SetDefault("server.host", "0.0.0.0")
	v.SetDefault("server.port", 8086)
	v.SetDefault("log.level", "info")
	v.SetDefault("log.format", "json")
	v.SetDefault("log.environment", "development")
	v.SetDefault("database.url", "")
	v.SetDefault("audit.durable_dsn", "")
	v.SetDefault("audit.skip_migration", false)
	v.SetDefault("tracing.enabled", false)
	v.SetDefault("tracing.service_version", "")
	v.SetDefault("tracing.exporter_endpoint", "")
	v.SetDefault("tracing.exporter_protocol", "")
	v.SetDefault("tracing.exporter_insecure", false)
	v.SetDefault("tracing.sampler_ratio", 0.0)
	v.SetDefault("metrics.addr", "") // empty: fleet default :9464
	v.SetDefault("invites.email_sender", "stdout")
	v.SetDefault("invites.signup_url_pattern", "")
	v.SetDefault("invites.ttl_hours", 168) // 7 days per E7-S2 AC
	v.SetDefault("lago.url", "")
	v.SetDefault("lago.api_key", "")

	v.SetConfigName("config")
	v.SetConfigType("yaml")
	v.AddConfigPath(".")
	v.AddConfigPath("./config")

	v.SetEnvPrefix("ENTITLEMENTS")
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
