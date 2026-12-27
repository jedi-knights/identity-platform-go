// Package container wires the entitlements-service dependency graph
// via go-platform/container. This is the composition root — every
// concrete type is chosen here, and platform.Resolve is used only in
// this package and in cmd/main.go.
package container

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/jedi-knights/go-logging/pkg/logging"
	"github.com/jedi-knights/go-platform/audit"
	platform "github.com/jedi-knights/go-platform/container"

	inboundhttp "github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/adapters/inbound/http"
	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/adapters/outbound/email"
	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/adapters/outbound/lago"
	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/adapters/outbound/memory"
	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/adapters/outbound/postgres"
	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/application"
	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/config"
	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/observability"
	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/ports"
)

// New constructs the entitlements-service container, registers all
// providers, and bootstraps eager registrations. Returns the container
// ready for use at the composition root.
func New(ctx context.Context, cfg *config.Config, log logging.Logger) (*platform.Container, error) {
	if cfg == nil || log == nil {
		return nil, fmt.Errorf("container: cfg and log are required")
	}

	c := platform.New()

	platform.Register(c, func(_ context.Context, _ *platform.Container) (*config.Config, error) {
		return cfg, nil
	})
	platform.Register(c, func(_ context.Context, _ *platform.Container) (logging.Logger, error) {
		return log, nil
	})
	platform.Register(c, auditEmitterProvider)
	platform.Register(c, accountRepoProvider)
	platform.Register(c, lagoClientProvider)
	platform.Register(c, accountServiceProvider)
	platform.Register(c, emailSenderProvider)
	platform.Register(c, inviteServiceProvider)
	platform.Register(c, httpHandlerProvider)

	if err := c.Bootstrap(ctx); err != nil {
		return nil, fmt.Errorf("bootstrapping container: %w", err)
	}
	return c, nil
}

// auditEmitterProvider builds the audit.Emitter per ADR-0018 + ADR-0019.
// When ENTITLEMENTS_AUDIT_DURABLE_DSN is set the emitter writes through
// a Postgres durable sink; otherwise it falls back to stderr-only.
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

// accountRepoProvider selects the account repository. When
// ENTITLEMENTS_DATABASE_URL is set the Postgres adapter is wired and
// the connection pool is registered as an OnClose hook so shutdown
// drains cleanly. When unset the in-memory adapter is used — fine for
// development, unsafe for anything that must survive a restart.
func accountRepoProvider(ctx context.Context, c *platform.Container) (ports.AccountRepository, error) {
	cfg := platform.MustResolve[*config.Config](ctx, c)
	log := platform.MustResolve[logging.Logger](ctx, c)
	if cfg.Database.URL == "" {
		log.Info("account repository: using in-memory adapter (ENTITLEMENTS_DATABASE_URL not set)")
		return memory.NewAccountRepository(), nil
	}
	if err := postgres.RunMigrations(cfg.Database.URL); err != nil {
		return nil, fmt.Errorf("account repository: running migrations: %w", err)
	}
	pool, err := postgres.Connect(ctx, cfg.Database.URL)
	if err != nil {
		return nil, fmt.Errorf("account repository: connecting to postgres: %w", err)
	}
	c.OnClose("account-repo-pool", func(_ context.Context) error {
		pool.Close()
		return nil
	})
	log.Info("account repository: using postgres adapter", "database_url_configured", true)
	return postgres.NewAccountRepository(pool), nil
}

// accountServiceProvider wires the application-layer service against
// its repository + audit emitter. Both concrete adapters (memory,
// postgres) also satisfy PlanRepository so the plan-activation use
// case (E5-S2) reads the same handle; a mismatch fails at composition,
// not at the first plan-selection request.
func accountServiceProvider(ctx context.Context, c *platform.Container) (*application.AccountService, error) {
	repo := platform.MustResolve[ports.AccountRepository](ctx, c)
	emitter := platform.MustResolve[audit.Emitter](ctx, c)
	plans, ok := repo.(ports.PlanRepository)
	if !ok {
		return nil, fmt.Errorf("account repository does not satisfy PlanRepository")
	}
	entitlements, ok := repo.(ports.EntitlementRepository)
	if !ok {
		return nil, fmt.Errorf("account repository does not satisfy EntitlementRepository")
	}
	// Lago is optional — WithLago accepts nil and EnsureBillingPortal
	// returns 503 when the client is unwired. Resolve returns (nil, err)
	// when the provider was never registered or Lago config is empty.
	lagoClient, _ := platform.Resolve[ports.LagoClient](ctx, c)
	cfg := platform.MustResolve[*config.Config](ctx, c)
	log := platform.MustResolve[logging.Logger](ctx, c)
	// Fetch Lago's webhook public key at startup. A failure here is
	// non-fatal: the account service starts with a nil key and the
	// webhook endpoint fails closed with 503 until Lago is reachable
	// again. This keeps the rest of the service (/health, /seats,
	// /entitlements) available during a Lago outage.
	pub, err := fetchLagoWebhookPublicKey(ctx, cfg.Lago.URL, cfg.Lago.APIKey)
	if err != nil {
		log.Warn("lago webhook public key unavailable at startup — webhook endpoint will 503", "err", err.Error())
	}
	return application.NewAccountService(repo).
		WithAudit(emitter, "entitlements-service").
		WithPlans(plans).
		WithEntitlements(entitlements).
		WithLago(lagoClient).
		WithLagoWebhookPublicKey(pub), nil
}

// fetchLagoWebhookPublicKey pulls the PEM-encoded RSA public key
// Lago uses to sign webhook JWTs from /api/v1/webhooks/public_key
// and parses it into an *rsa.PublicKey. Returns (nil, nil) when
// Lago is not configured so the composition root stays side-effect-
// free for memory-backed dev. The Lago response body is base64-
// encoded PEM; we decode then PEM-parse.
func fetchLagoWebhookPublicKey(ctx context.Context, baseURL, apiKey string) (*rsa.PublicKey, error) {
	if baseURL == "" || apiKey == "" {
		return nil, nil
	}
	b64, err := getLagoPublicKeyBody(ctx, baseURL, apiKey)
	if err != nil {
		return nil, err
	}
	return parseLagoPublicKey(b64)
}

// getLagoPublicKeyBody issues the HTTP GET and returns the raw
// response body (base64-wrapped PEM). Split from parse so the
// transport concerns stay in one place.
func getLagoPublicKeyBody(ctx context.Context, baseURL, apiKey string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/v1/webhooks/public_key", nil)
	if err != nil {
		return nil, fmt.Errorf("build public-key request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch public key: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("lago public key endpoint returned %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 8*1024))
}

// parseLagoPublicKey turns the base64-wrapped PEM Lago returns into
// the typed RSA key the handler wants. Separated from the fetch so
// each stays inside the gocyclo budget and so unit tests can
// exercise the parser without a mocked HTTP server.
func parseLagoPublicKey(b64 []byte) (*rsa.PublicKey, error) {
	pemBytes, err := base64.StdEncoding.DecodeString(string(b64))
	if err != nil {
		return nil, fmt.Errorf("decode base64 public key: %w", err)
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("decode PEM public key: no PEM block")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse PKIX public key: %w", err)
	}
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("lago public key is not RSA")
	}
	return rsaPub, nil
}

// lagoClientProvider wires the Lago outbound HTTP client. Nil when
// ENTITLEMENTS_LAGO_URL (or the API key) is empty — the billing-
// portal endpoint then degrades to 503 via EnsureBillingPortal's
// nil-client branch. 10s timeout is generous for Lago's API; the
// hosted-portal URL call that surfaces to the end-user is the one we
// care about, and Lago's own SLO on it is well under this.
func lagoClientProvider(ctx context.Context, c *platform.Container) (ports.LagoClient, error) {
	cfg := platform.MustResolve[*config.Config](ctx, c)
	if cfg.Lago.URL == "" || cfg.Lago.APIKey == "" {
		return nil, nil
	}
	httpClient := &http.Client{Timeout: 10 * time.Second}
	return lago.NewClient(cfg.Lago.URL, cfg.Lago.APIKey, httpClient), nil
}

// emailSenderProvider selects the outbound email adapter per the
// ENTITLEMENTS_EMAIL_SENDER env var. stdout (default) writes each
// send to stderr as a JSON line; noop drops silently.
func emailSenderProvider(ctx context.Context, c *platform.Container) (ports.EmailSender, error) {
	cfg := platform.MustResolve[*config.Config](ctx, c)
	log := platform.MustResolve[logging.Logger](ctx, c)
	switch cfg.Invites.EmailSender {
	case "noop":
		log.Info("email sender: noop (invites will not be delivered)")
		return email.NewNoopSender(), nil
	case "stdout", "":
		log.Info("email sender: stdout — invite payloads written to stderr as JSON lines")
		return email.NewStdoutSender(), nil
	default:
		return nil, fmt.Errorf("email sender: unknown ENTITLEMENTS_EMAIL_SENDER value %q (want stdout|noop)", cfg.Invites.EmailSender)
	}
}

// inviteServiceProvider wires the invite use case. The signup URL
// pattern is validated for the {{token}} placeholder at bootstrap so
// a misconfigured deployment fails fast, not on the first invite.
func inviteServiceProvider(ctx context.Context, c *platform.Container) (*application.InviteService, error) {
	cfg := platform.MustResolve[*config.Config](ctx, c)
	repo := platform.MustResolve[ports.AccountRepository](ctx, c)
	emitter := platform.MustResolve[audit.Emitter](ctx, c)
	sender := platform.MustResolve[ports.EmailSender](ctx, c)

	// Invite repo is not registered on the container yet — it lives
	// only in memory. Wire the in-memory implementation directly for
	// now; a Postgres adapter can be added behind a env-var switch
	// in a follow-up if durability of pending invites matters before
	// then.
	inviteRepo := memory.NewInviteRepository()

	ttl := time.Duration(cfg.Invites.TTLHours) * time.Hour
	if ttl <= 0 {
		ttl = 7 * 24 * time.Hour
	}
	pattern := cfg.Invites.SignupURLPattern
	if pattern == "" {
		return nil, fmt.Errorf("invite service: ENTITLEMENTS_INVITE_SIGNUP_URL_PATTERN is required")
	}
	svc := application.NewInviteService(repo, inviteRepo, sender, application.InviteConfig{
		TTL:              ttl,
		SignupURLPattern: pattern,
	}).WithAudit(emitter, "entitlements-service")
	return svc, nil
}

// httpHandlerProvider wires the inbound HTTP adapter.
func httpHandlerProvider(ctx context.Context, c *platform.Container) (*inboundhttp.Handler, error) {
	accts := platform.MustResolve[*application.AccountService](ctx, c)
	invites := platform.MustResolve[*application.InviteService](ctx, c)
	log := platform.MustResolve[logging.Logger](ctx, c)
	return inboundhttp.NewHandler(accts, invites, log), nil
}
