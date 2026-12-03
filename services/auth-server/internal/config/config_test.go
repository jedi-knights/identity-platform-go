package config_test

import (
	"strings"
	"testing"

	"github.com/ocrosby/identity-platform-go/services/auth-server/internal/config"
)

func TestLoad_DefaultSigningAlgIsRS256(t *testing.T) {
	// Arrange — no AUTH_* env vars set; no insecure HS256 key.
	t.Setenv("AUTH_JWT_SIGNING_KEY", "")

	// Act
	cfg, err := config.Load()

	// Assert
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.JWT.SigningAlg != "RS256" {
		t.Errorf("default SigningAlg = %q, want %q", cfg.JWT.SigningAlg, "RS256")
	}
}

func TestLoad_RS256AcceptsEmptyHS256Key(t *testing.T) {
	// Arrange — RS256 mode does not need the HS256 signing_key.
	t.Setenv("AUTH_JWT_SIGNING_ALG", "RS256")
	t.Setenv("AUTH_JWT_SIGNING_KEY", "")

	// Act
	cfg, err := config.Load()

	// Assert
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.JWT.SigningAlg != "RS256" {
		t.Errorf("SigningAlg = %q, want %q", cfg.JWT.SigningAlg, "RS256")
	}
}

func TestLoad_HS256StillRequiresStrongKey(t *testing.T) {
	// Arrange — explicit HS256 mode without a strong key must fail validation.
	t.Setenv("AUTH_JWT_SIGNING_ALG", "HS256")
	t.Setenv("AUTH_JWT_SIGNING_KEY", "too-short")

	// Act
	_, err := config.Load()

	// Assert
	if err == nil {
		t.Fatal("expected error for HS256 with short signing key, got nil")
	}
	if !strings.Contains(err.Error(), "signing") {
		t.Errorf("error = %v, want one mentioning 'signing'", err)
	}
}

func TestLoad_HS256RejectsInsecureDefault(t *testing.T) {
	// Arrange
	t.Setenv("AUTH_JWT_SIGNING_ALG", "HS256")
	t.Setenv("AUTH_JWT_SIGNING_KEY", "change-me-in-production")

	// Act
	_, err := config.Load()

	// Assert
	if err == nil {
		t.Fatal("expected error for insecure default HS256 key, got nil")
	}
}

func TestLoad_UnknownSigningAlgRejected(t *testing.T) {
	// Arrange
	t.Setenv("AUTH_JWT_SIGNING_ALG", "ES256") // not yet supported
	t.Setenv("AUTH_JWT_SIGNING_KEY", "")

	// Act
	_, err := config.Load()

	// Assert
	if err == nil {
		t.Fatal("expected error for unsupported signing alg, got nil")
	}
}

func TestLoad_RS256WithMalformedPEMRejected(t *testing.T) {
	// Arrange
	t.Setenv("AUTH_JWT_SIGNING_ALG", "RS256")
	t.Setenv("AUTH_JWT_SIGNING_KEY", "")
	t.Setenv("AUTH_JWT_RSA_PRIVATE_KEY_PEM", "definitely not pem")

	// Act
	_, err := config.Load()

	// Assert
	if err == nil {
		t.Fatal("expected error for malformed RSA PEM, got nil")
	}
}

func TestLoad_OIDCIssuerReadFromEnv(t *testing.T) {
	// Arrange — every other jwt.* field has a v.SetDefault call in Load;
	// oidc_issuer previously had none, which meant viper's AutomaticEnv
	// never surfaced AUTH_JWT_OIDC_ISSUER through Unmarshal — id_token
	// issuance was unreachable via env var configuration in practice.
	t.Setenv("AUTH_JWT_SIGNING_KEY", "")
	t.Setenv("AUTH_JWT_OIDC_ISSUER", "https://issuer.example.com")

	// Act
	cfg, err := config.Load()

	// Assert
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.JWT.OIDCIssuer != "https://issuer.example.com" {
		t.Errorf("OIDCIssuer = %q, want %q", cfg.JWT.OIDCIssuer, "https://issuer.example.com")
	}
}

func TestLoad_IDTokenTTLSecondsReadFromEnv(t *testing.T) {
	// Arrange — same missing-default gap as OIDCIssuer: with no default,
	// AUTH_JWT_ID_TOKEN_TTL_SECONDS never reached the struct, silently
	// leaving IDTokenTTLSeconds at its zero value (id_token issued with
	// exp == iat, i.e. already expired).
	t.Setenv("AUTH_JWT_SIGNING_KEY", "")
	t.Setenv("AUTH_JWT_ID_TOKEN_TTL_SECONDS", "600")

	// Act
	cfg, err := config.Load()

	// Assert
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.JWT.IDTokenTTLSeconds != 600 {
		t.Errorf("IDTokenTTLSeconds = %d, want 600", cfg.JWT.IDTokenTTLSeconds)
	}
}

func TestLoad_PlanScopeClaimNamespaceReadFromEnv(t *testing.T) {
	// Arrange — same missing-default gap as OIDCIssuer and
	// IDTokenTTLSeconds (both already covered above): with no
	// v.SetDefault call for jwt.plan_scope_claim_namespace, viper's
	// AutomaticEnv silently never surfaced AUTH_JWT_PLAN_SCOPE_CLAIM_NAMESPACE
	// through Unmarshal, so PlanScopeProjectionGenerator always saw
	// an empty namespace and pass-through'd — discovered 2026-11-25
	// when the deployed env var failed to project the cutline
	// plan_scope claim into issued tokens.
	t.Setenv("AUTH_JWT_SIGNING_KEY", "")
	t.Setenv("AUTH_JWT_PLAN_SCOPE_CLAIM_NAMESPACE", "https://thecutline.app/plan_scope")

	// Act
	cfg, err := config.Load()

	// Assert
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.JWT.PlanScopeClaimNamespace != "https://thecutline.app/plan_scope" {
		t.Errorf("PlanScopeClaimNamespace = %q, want %q",
			cfg.JWT.PlanScopeClaimNamespace, "https://thecutline.app/plan_scope")
	}
}

func TestLoad_TokenRateLimitPerMinuteReadFromEnv(t *testing.T) {
	// Arrange — same missing-default gap this test family already
	// covers (OIDCIssuer, IDTokenTTLSeconds, PlanScopeClaimNamespace):
	// without v.SetDefault, viper's AutomaticEnv silently never
	// surfaces the var and the config field stays zero. Pin that
	// AUTH_TOKEN_RATE_LIMIT_PER_MINUTE reaches Token.RateLimitPerMinute
	// so a future refactor can't regress the binding undetected.
	t.Setenv("AUTH_JWT_SIGNING_KEY", "")
	t.Setenv("AUTH_TOKEN_RATE_LIMIT_PER_MINUTE", "30")

	// Act
	cfg, err := config.Load()

	// Assert
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Token.RateLimitPerMinute != 30 {
		t.Errorf("Token.RateLimitPerMinute = %d, want 30", cfg.Token.RateLimitPerMinute)
	}
}

func TestLoad_IDTokenTTLSecondsDefaultsTo300(t *testing.T) {
	// Arrange — no AUTH_JWT_ID_TOKEN_TTL_SECONDS set.
	t.Setenv("AUTH_JWT_SIGNING_KEY", "")

	// Act
	cfg, err := config.Load()

	// Assert
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.JWT.IDTokenTTLSeconds != 300 {
		t.Errorf("default IDTokenTTLSeconds = %d, want 300", cfg.JWT.IDTokenTTLSeconds)
	}
}

// ADR-0030 — AUTH_RESOURCE_INDICATORS is the RFC 8707 allow-list. It is
// comma-separated on the wire, same shape as AUTH_JWT_AUDIENCE.
func TestLoad_ResourceIndicatorsReadFromEnv(t *testing.T) {
	// Arrange
	t.Setenv("AUTH_RESOURCE_INDICATORS", "https://a.example.com,https://b.example.com")

	// Act
	cfg, err := config.Load()

	// Assert
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := []string{"https://a.example.com", "https://b.example.com"}
	if len(cfg.Resource.Indicators) != len(want) {
		t.Fatalf("Resource.Indicators = %q, want %q", cfg.Resource.Indicators, want)
	}
	for i := range want {
		if cfg.Resource.Indicators[i] != want[i] {
			t.Fatalf("Resource.Indicators = %q, want %q", cfg.Resource.Indicators, want)
		}
	}
}

func TestLoad_ResourceIndicatorsDefaultEmpty(t *testing.T) {
	// Arrange — variable deliberately absent.
	t.Setenv("AUTH_RESOURCE_INDICATORS", "")

	// Act
	cfg, err := config.Load()

	// Assert
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.Resource.Indicators) != 0 {
		t.Fatalf("Resource.Indicators = %q, want empty", cfg.Resource.Indicators)
	}
}

// AllowedResources is the resolution rule from ADR-0030: an unset allow-list
// falls back to the deployment-wide audience, so a deployment that configures
// nothing still rejects every resource it does not know about rather than
// accepting anything.
func TestAllowedResources(t *testing.T) {
	tests := []struct {
		name       string
		indicators []string
		audience   []string
		want       []string
	}{
		{
			name:       "explicit allow-list wins",
			indicators: []string{"https://a.example.com"},
			audience:   []string{"https://aud.example.com"},
			want:       []string{"https://a.example.com"},
		},
		{
			name:       "unset allow-list falls back to the audience",
			indicators: nil,
			audience:   []string{"https://aud.example.com"},
			want:       []string{"https://aud.example.com"},
		},
		{
			name:       "both unset yields nothing askable",
			indicators: nil,
			audience:   nil,
			want:       nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Arrange
			cfg := config.Config{
				JWT:      config.JWTConfig{Audience: tc.audience},
				Resource: config.ResourceConfig{Indicators: tc.indicators},
			}

			// Act
			got := cfg.AllowedResources()

			// Assert
			if len(got) != len(tc.want) {
				t.Fatalf("AllowedResources() = %q, want %q", got, tc.want)
			}
			for i := range tc.want {
				if got[i] != tc.want[i] {
					t.Fatalf("AllowedResources() = %q, want %q", got, tc.want)
				}
			}
		})
	}
}

func TestLoad_ClientFetchAllowLocalhost_DefaultsToFalse(t *testing.T) {
	// Arrange — the one setting that re-opens 127.0.0.1 to a URL a client
	// chose. An operator who sets nothing must get the guarded behaviour.
	t.Setenv("AUTH_JWT_SIGNING_KEY", strings.Repeat("a", 32))

	// Act
	cfg, err := config.Load()

	// Assert
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.ClientFetch.AllowLocalhost {
		t.Error("client_fetch.allow_localhost defaulted to true; want false")
	}
}

func TestLoad_ClientFetchAllowLocalhost_ReadsEnv(t *testing.T) {
	// Arrange
	t.Setenv("AUTH_JWT_SIGNING_KEY", strings.Repeat("a", 32))
	t.Setenv("AUTH_CLIENT_FETCH_ALLOW_LOCALHOST", "true")

	// Act
	cfg, err := config.Load()

	// Assert
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.ClientFetch.AllowLocalhost {
		t.Error("AUTH_CLIENT_FETCH_ALLOW_LOCALHOST=true did not reach the config")
	}
}
