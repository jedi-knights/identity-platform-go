//go:build unit

package application_test

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/ocrosby/identity-platform-go/services/example-resource-service/internal/application"
	"github.com/ocrosby/identity-platform-go/services/example-resource-service/internal/domain"
)

func validProviderConfig() application.ProtectedResourceMetadataConfig {
	return application.ProtectedResourceMetadataConfig{
		Resource:              "https://api.example.com",
		AuthorizationServer:   "https://auth.example.com",
		ScopesSupported:       []string{"read", "write"},
		ResourceName:          "example-resource-service",
		ResourceDocumentation: "https://github.com/jedi-knights/identity-platform-go",
	}
}

func TestNewProtectedResourceMetadataProvider_RejectsInvalidResource(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		resource string
		prod     bool
	}{
		{name: "empty", resource: ""},
		{name: "relative", resource: "/v1"},
		{name: "fragment", resource: "https://api.example.com/v1#x"},
		{name: "cleartext non-loopback in production", resource: "http://api.example.com", prod: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange
			cfg := validProviderConfig()
			cfg.Resource = tc.resource
			cfg.RequireHTTPS = tc.prod

			// Act
			_, err := application.NewProtectedResourceMetadataProvider(cfg)

			// Assert
			if !errors.Is(err, domain.ErrInvalidResourceIdentifier) {
				t.Fatalf("error = %v, want it to wrap ErrInvalidResourceIdentifier", err)
			}
		})
	}
}

func TestProtectedResourceMetadata_Fields(t *testing.T) {
	t.Parallel()

	// Arrange
	p, err := application.NewProtectedResourceMetadataProvider(validProviderConfig())
	if err != nil {
		t.Fatalf("constructing provider: %v", err)
	}

	// Act
	doc := p.Metadata()

	// Assert
	lists := []struct {
		member string
		got    []string
		want   []string
		why    string
	}{
		{
			member: "authorization_servers",
			got:    doc.AuthorizationServers,
			want:   []string{"https://auth.example.com"},
			why:    "the configured issuer",
		},
		{
			member: "scopes_supported",
			got:    doc.ScopesSupported,
			want:   []string{"read", "write"},
			why:    "the scopes the router enforces",
		},
		{
			member: "bearer_methods_supported",
			got:    doc.BearerMethodsSupported,
			want:   []string{"header"},
			why:    "RFC 6750 §2.1 only — the middleware reads the Authorization header and nothing else",
		},
		{
			member: "dpop_signing_alg_values_supported",
			got:    doc.DPoPSigningAlgValuesSupported,
			want:   []string{"ES256", "RS256"},
			why:    "a proof this service verifies must be one the AS would have bound",
		},
	}
	for _, tc := range lists {
		if !slices.Equal(tc.got, tc.want) {
			t.Errorf("%s = %q, want %q (%s)", tc.member, tc.got, tc.want, tc.why)
		}
	}

	scalars := []struct {
		member string
		got    string
		want   string
	}{
		{member: "resource", got: doc.Resource, want: "https://api.example.com"},
		{member: "resource_name", got: doc.ResourceName, want: "example-resource-service"},
	}
	for _, tc := range scalars {
		if tc.got != tc.want {
			t.Errorf("%s = %q, want %q", tc.member, tc.got, tc.want)
		}
	}

	// DPoP is enforced per route, not service-wide; true would assert it of
	// every route and be wrong.
	if doc.DPoPBoundAccessTokensRequired {
		t.Error("dpop_bound_access_tokens_required = true, want false — DPoP is per-route here")
	}
}

// The HS256 standalone-dev fallback has no authorization server to name, and
// an empty array would tell a client to go looking.
func TestProtectedResourceMetadata_OmitsAuthorizationServersWhenIssuerUnset(t *testing.T) {
	t.Parallel()

	// Arrange
	cfg := validProviderConfig()
	cfg.AuthorizationServer = ""
	p, err := application.NewProtectedResourceMetadataProvider(cfg)
	if err != nil {
		t.Fatalf("constructing provider: %v", err)
	}

	// Act
	body, err := json.Marshal(p.Metadata())
	if err != nil {
		t.Fatalf("marshaling document: %v", err)
	}

	// Assert
	var decoded map[string]any
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("decoding document: %v", err)
	}
	if _, present := decoded["authorization_servers"]; present {
		t.Errorf("authorization_servers present in %s, want the member omitted entirely", body)
	}
}

// Every member ADR-0031 declines to emit is declined for a stated reason.
// Pinning their absence is what keeps a future "the config value is right
// there" change from quietly mislabelling the authorization server's keys as
// this resource's own.
func TestProtectedResourceMetadata_OmitsUnsupportedMembers(t *testing.T) {
	t.Parallel()

	// Arrange
	p, err := application.NewProtectedResourceMetadataProvider(validProviderConfig())
	if err != nil {
		t.Fatalf("constructing provider: %v", err)
	}

	// Act
	body, err := json.Marshal(p.Metadata())
	if err != nil {
		t.Fatalf("marshaling document: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("decoding document: %v", err)
	}

	// Assert
	for _, member := range []string{
		"jwks_uri",
		"resource_signing_alg_values_supported",
		"tls_client_certificate_bound_access_tokens",
		"authorization_details_types_supported",
		"signed_metadata",
		"resource_policy_uri",
		"resource_tos_uri",
	} {
		if _, present := decoded[member]; present {
			t.Errorf("%q is emitted; ADR-0031 declines it — see that ADR's Fields section", member)
		}
	}
	// dpop_bound_access_tokens_required is the one false-valued member that
	// must still appear, so a client reads a stated answer rather than
	// inferring one from silence.
	if _, present := decoded["dpop_bound_access_tokens_required"]; !present {
		t.Error("dpop_bound_access_tokens_required is omitted, want it emitted as false")
	}
}

func TestProtectedResourceMetadataProvider_URLsUsePathInsertion(t *testing.T) {
	t.Parallel()

	// Arrange
	cfg := validProviderConfig()
	cfg.Resource = "https://api.example.com/v1"
	p, err := application.NewProtectedResourceMetadataProvider(cfg)
	if err != nil {
		t.Fatalf("constructing provider: %v", err)
	}

	// Act / Assert
	if got, want := p.WellKnownPath(), "/.well-known/oauth-protected-resource/v1"; got != want {
		t.Errorf("WellKnownPath() = %q, want %q", got, want)
	}
	if got, want := p.MetadataURL(), "https://api.example.com/.well-known/oauth-protected-resource/v1"; got != want {
		t.Errorf("MetadataURL() = %q, want %q", got, want)
	}
}
