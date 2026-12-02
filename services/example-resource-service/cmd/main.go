package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/jedi-knights/go-logging/pkg/logging"
	platform "github.com/jedi-knights/go-platform/container"
	"github.com/jedi-knights/go-platform/httpserver"
	"github.com/jedi-knights/go-platform/jwtutil"
	platformotel "github.com/jedi-knights/go-platform/otel"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"

	inboundhttp "github.com/ocrosby/identity-platform-go/services/example-resource-service/internal/adapters/inbound/http"
	"github.com/ocrosby/identity-platform-go/services/example-resource-service/internal/application"
	"github.com/ocrosby/identity-platform-go/services/example-resource-service/internal/config"
	"github.com/ocrosby/identity-platform-go/services/example-resource-service/internal/container"
	"github.com/ocrosby/identity-platform-go/services/example-resource-service/internal/ports"
)

// @title           Example Resource Service API
// @version         1.0
// @description     Protected resource API demonstrating JWT authentication and scope enforcement.
// @host            localhost:8085
// @BasePath        /
// @securityDefinitions.apikey BearerAuth
// @in header
// @name Authorization
func main() {
	if err := newRootCmd().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// resourceDocumentationURL is the human-readable documentation this service
// advertises as RFC 9728's resource_documentation, mirroring ADR-0012's
// static service_documentation on the authorization-server side.
const resourceDocumentationURL = "https://github.com/jedi-knights/identity-platform-go"

func newRootCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "example-resource-service",
		Short: "Example Resource Service",
		RunE:  run,
	}
}

func run(_ *cobra.Command, _ []string) error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}

	startCtx, startCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer startCancel()

	obs, shutdownObs, err := setupObservability(startCtx, cfg)
	if err != nil {
		return err
	}
	logger := obs.Logger
	defer shutdownWithTimeout(logger, "observability", 5*time.Second, shutdownObs)

	ctr, err := container.New(startCtx, cfg, logger)
	if err != nil {
		return fmt.Errorf("creating container: %w", err)
	}
	defer shutdownWithTimeout(logger, "container", 30*time.Second, ctr.Close)

	handler := platform.MustResolve[*inboundhttp.Handler](startCtx, ctr)
	introspector := platform.MustResolve[ports.TokenIntrospector](startCtx, ctr)
	keySource := platform.MustResolve[jwtutil.KeySource](startCtx, ctr)
	// otelhttp wraps the router so every inbound request becomes a
	// server span; traceparent headers from the client are honoured by
	// the W3C TraceContext propagator that go-platform/otel registers.
	// The wrapper is a no-op when tracing is disabled.
	metadata, err := protectedResourceMetadata(cfg)
	if err != nil {
		return err
	}
	routerCfg := inboundhttp.RouterConfig{
		Handler:      handler,
		Logger:       logger,
		SigningKey:   []byte(cfg.JWT.SigningKey),
		KeySource:    keySource,
		Introspector: introspector,
		Audience:     cfg.JWT.Audience,
		Issuer:       cfg.JWT.Issuer,
	}
	// Left as a nil interface when unconfigured — assigning a typed nil
	// pointer here would make the interface non-nil and register a route
	// that serves an unusable document.
	if metadata != nil {
		routerCfg.Metadata = metadata
	}
	router := otelhttp.NewHandler(
		inboundhttp.NewRouter(routerCfg),
		"example-resource-service",
		otelhttp.WithSpanNameFormatter(func(_ string, r *http.Request) string {
			return r.Method + " " + r.URL.Path
		}),
	)

	addr := fmt.Sprintf("%s:%d", cfg.Server.Host, cfg.Server.Port)
	logger.Info("starting example-resource-service", "addr", addr)

	// Run serves until SIGINT/SIGTERM, then drains in-flight requests within the
	// standard shutdown budget.
	if err := httpserver.New(addr, router).Run(context.Background()); err != nil {
		return err
	}
	logger.Info("server stopped")
	return nil
}

// protectedResourceMetadata builds the RFC 9728 provider from running config
// (ADR-0031), or returns nil when no resource identifier is configured.
//
// RESOURCE_JWT_AUDIENCE is the resource identifier: it is already the value
// the auth middleware validates `aud` against, so publishing it here cannot
// disagree with what the service actually accepts. When it is unset — the
// HS256 standalone-dev fallback — there is no identifier to publish, the
// well-known route is not registered, and every WWW-Authenticate keeps its
// pre-ADR-0031 shape.
//
// An identifier that is set but malformed is a startup failure rather than a
// degraded mode. A document a client cannot act on is worse than no document,
// because the 401 would point at it.
func protectedResourceMetadata(cfg *config.Config) (*application.ProtectedResourceMetadataProvider, error) {
	if cfg.JWT.Audience == "" {
		return nil, nil
	}
	provider, err := application.NewProtectedResourceMetadataProvider(
		application.ProtectedResourceMetadataConfig{
			Resource:            cfg.JWT.Audience,
			AuthorizationServer: cfg.JWT.Issuer,
			// Derived from the routing table, not restated here — see
			// routes.go's scopeByRoute.
			ScopesSupported:       inboundhttp.ProtectedResourceScopes(),
			ResourceName:          "example-resource-service",
			ResourceDocumentation: resourceDocumentationURL,
			RequireHTTPS:          cfg.Log.Environment == "production",
		})
	if err != nil {
		return nil, fmt.Errorf("building protected resource metadata: %w", err)
	}
	return provider, nil
}

// setupObservability wires traces, metrics, and logs through otel.New and
// starts the Prometheus scrape listener (RESOURCE_METRICS_ADDR, default :9464).
// Trace export is controlled by RESOURCE_TRACING_ENABLED: when off the tracer never
// samples, but metrics and the span-aware logger still run. The returned
// shutdown stops the listener and flushes the providers.
func setupObservability(ctx context.Context, cfg *config.Config) (*platformotel.Observability, func(context.Context) error, error) {
	sampler := cfg.Tracing.SamplerRatio
	if !cfg.Tracing.Enabled {
		sampler = -1 // negative ratio is a parent-based never-sample; see otel.Config.SamplerRatio
	}
	obs, err := platformotel.New(ctx, platformotel.Config{
		ServiceName:      "example-resource-service",
		ServiceVersion:   cfg.Tracing.ServiceVersion,
		Environment:      cfg.Log.Environment,
		ExporterEndpoint: cfg.Tracing.ExporterEndpoint,
		ExporterProtocol: cfg.Tracing.ExporterProtocol,
		ExporterInsecure: cfg.Tracing.ExporterInsecure,
		SamplerRatio:     sampler,
		LogLevel:         cfg.Log.Level,
		LogFormat:        cfg.Log.Format,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("setting up observability: %w", err)
	}

	metricsSrv, err := httpserver.StartMetricsServer(cfg.Metrics.Addr, "", obs.PromHandler)
	if err != nil {
		_ = obs.Shutdown(ctx) // best-effort cleanup; the listen error is the actionable one
		return nil, nil, fmt.Errorf("starting metrics server: %w", err)
	}
	obs.Logger.Info("observability ready",
		"tracing_enabled", cfg.Tracing.Enabled, "metrics_addr", metricsSrv.Server.Addr)

	shutdown := func(sctx context.Context) error {
		return errors.Join(metricsSrv.Shutdown(sctx), obs.Shutdown(sctx))
	}
	return obs, shutdown, nil
}

// shutdownWithTimeout runs fn with its own bounded context and logs any
// error against the supplied name.
func shutdownWithTimeout(logger logging.Logger, name string, timeout time.Duration, fn func(context.Context) error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := fn(ctx); err != nil {
		logger.Error(name+" shutdown error", "err", err)
	}
}
