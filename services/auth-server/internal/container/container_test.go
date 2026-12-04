package container_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jedi-knights/go-logging/pkg/logging"
	platform "github.com/jedi-knights/go-platform/container"

	inboundhttp "github.com/ocrosby/identity-platform-go/services/auth-server/internal/adapters/inbound/http"
	"github.com/ocrosby/identity-platform-go/services/auth-server/internal/adapters/outbound/clientfetch"
	"github.com/ocrosby/identity-platform-go/services/auth-server/internal/config"
	"github.com/ocrosby/identity-platform-go/services/auth-server/internal/container"
	"github.com/ocrosby/identity-platform-go/services/auth-server/internal/domain"
)

// minimalConfig returns a config with all external URLs empty (in-memory
// fallbacks) and a signing key that passes validation (≥32 chars, not an
// insecure default).
func minimalConfig() *config.Config {
	return &config.Config{
		JWT: config.JWTConfig{
			SigningKey: "this-is-a-valid-signing-key-for-tests-only",
			Issuer:     "test-issuer",
		},
		Token: config.TokenConfig{
			TTLSeconds:             300,
			RefreshTokenTTLSeconds: 604800,
		},
	}
}

func testLogger(t *testing.T) logging.Logger {
	t.Helper()
	return logging.New(logging.Config{Level: "info", Format: "text", Environment: "test"})
}

func TestNew_NilConfig_ReturnsError(t *testing.T) {
	_, err := container.New(context.Background(), nil, testLogger(t))
	if err == nil {
		t.Fatal("expected error for nil config, got nil")
	}
}

func TestNew_MinimalConfig_ReturnsContainer(t *testing.T) {
	ctx := context.Background()
	cfg := minimalConfig()
	c, err := container.New(ctx, cfg, testLogger(t))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if c == nil {
		t.Fatal("expected non-nil container")
	}
	if handler := platform.MustResolve[*inboundhttp.Handler](ctx, c); handler == nil {
		t.Error("expected non-nil Handler resolved from container")
	}
	if gotCfg := platform.MustResolve[*config.Config](ctx, c); gotCfg != cfg {
		t.Error("expected the same Config pointer that was passed to New")
	}
}

func TestNew_DevSeedClients_ReturnsContainer(t *testing.T) {
	ctx := context.Background()
	cfg := minimalConfig()
	cfg.DevSeedClients = true
	cfg.DevClientSecret = "dev-secret"

	c, err := container.New(ctx, cfg, testLogger(t))
	if err != nil {
		t.Fatalf("unexpected error with dev seed clients: %v", err)
	}
	if c == nil {
		t.Fatal("expected non-nil container")
	}
}

func TestNew_RS256Default_GeneratesInMemoryKeySet(t *testing.T) {
	// Arrange — config with SigningAlg = "RS256", no PEM. Container must
	// generate an in-memory RSA keypair and resolve a non-nil KeySet.
	ctx := context.Background()
	cfg := minimalConfig()
	cfg.JWT.SigningAlg = config.SigningAlgRS256
	cfg.JWT.SigningKey = "" // HS256 secret irrelevant under RS256

	// Act
	c, err := container.New(ctx, cfg, testLogger(t))

	// Assert
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	keys := platform.MustResolve[*domain.KeySet](ctx, c)
	if keys == nil {
		t.Fatal("expected non-nil KeySet from container")
	}
	if keys.Current() == nil {
		t.Fatal("KeySet.Current() = nil; expected a generated signing key")
	}
	if keys.Current().KID == "" {
		t.Error("Current().KID is empty; want a non-empty kid")
	}
}

func TestNew_RS256EmptyAlg_TreatedAsRS256(t *testing.T) {
	// Arrange — zero-value SigningAlg should behave the same as "RS256".
	ctx := context.Background()
	cfg := minimalConfig()
	cfg.JWT.SigningAlg = ""
	cfg.JWT.SigningKey = ""

	// Act
	c, err := container.New(ctx, cfg, testLogger(t))

	// Assert
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	keys := platform.MustResolve[*domain.KeySet](ctx, c)
	if keys == nil || keys.Current() == nil {
		t.Fatal("expected RS256 default to produce a KeySet with a current key")
	}
}

func TestNew_HS256Mode_SkipsKeySet(t *testing.T) {
	// Arrange — explicit HS256 mode keeps the legacy shared-key path.
	ctx := context.Background()
	cfg := minimalConfig()
	cfg.JWT.SigningAlg = config.SigningAlgHS256
	// minimalConfig already sets a 42-char HS256 SigningKey.

	// Act
	c, err := container.New(ctx, cfg, testLogger(t))

	// Assert
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if h := platform.MustResolve[*inboundhttp.Handler](ctx, c); h == nil {
		t.Fatal("expected Handler under HS256 mode")
	}
}

// TestClientSuppliedFetcher_RefusesLoopbackByDefault verifies the wiring, not
// the policy: the guarded fetcher the container hands out must be the
// production-shaped one when nothing is configured. The policy itself is
// covered in the clientfetch package.
func TestClientSuppliedFetcher_RefusesLoopbackByDefault(t *testing.T) {
	// Arrange
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	t.Cleanup(srv.Close)
	ctx := context.Background()
	c, err := container.New(ctx, minimalConfig(), testLogger(t))
	if err != nil {
		t.Fatalf("container.New: %v", err)
	}
	fetcher := platform.MustResolve[*clientfetch.Fetcher](ctx, c)

	// Act
	_, err = fetcher.Get(ctx, "https"+strings.TrimPrefix(srv.URL, "http"))

	// Assert
	if !errors.Is(err, clientfetch.ErrBlockedAddress) {
		t.Fatalf("Get error = %v, want ErrBlockedAddress", err)
	}
}

// TestClientSuppliedFetcher_AllowsLoopbackWhenConfigured pins the development
// escape hatch: a client's JWKS endpoint running on the same machine is
// reachable only when AUTH_CLIENT_FETCH_ALLOW_LOCALHOST says so.
func TestClientSuppliedFetcher_AllowsLoopbackWhenConfigured(t *testing.T) {
	// Arrange
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	t.Cleanup(srv.Close)
	cfg := minimalConfig()
	cfg.ClientFetch.AllowLocalhost = true
	ctx := context.Background()
	c, err := container.New(ctx, cfg, testLogger(t))
	if err != nil {
		t.Fatalf("container.New: %v", err)
	}
	fetcher := platform.MustResolve[*clientfetch.Fetcher](ctx, c)

	// Act
	body, err := fetcher.Get(ctx, srv.URL)

	// Assert
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if string(body) != `{"keys":[]}` {
		t.Errorf("body = %q, want the served document", body)
	}
}
