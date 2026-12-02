//go:build unit

package domain_test

import (
	"errors"
	"testing"

	"github.com/ocrosby/identity-platform-go/services/example-resource-service/internal/domain"
)

// RFC 9728 §2: the resource identifier is an absolute URI with no fragment.
// ADR-0031 adds the deployment rule — https in production, http only on
// localhost in development. Deliberately the same syntax rule ADR-0030
// applies to the `resource` request parameter in auth-server: the value a
// client sends there is the value this document publishes, and they have to
// agree byte-for-byte for audience validation to work.
func TestValidateResourceIdentifier(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		raw          string
		requireHTTPS bool
		wantErr      bool
	}{
		{name: "https origin", raw: "https://api.example.com"},
		{name: "https with path", raw: "https://api.example.com/v1"},
		{name: "https in production", raw: "https://api.example.com", requireHTTPS: true},
		{
			// RFC 8707 §2 permits a query component while discouraging it;
			// ADR-0030 accepts one on the request side, so this must too.
			name: "query component is permitted",
			raw:  "https://api.example.com/v1?tenant=acme",
		},
		{name: "http localhost in development", raw: "http://localhost:8085"},
		{name: "http loopback address in development", raw: "http://127.0.0.1:8085"},
		{name: "http localhost is rejected in production", raw: "http://localhost:8085", requireHTTPS: true, wantErr: true},
		{name: "http non-localhost is rejected even in development", raw: "http://api.example.com", wantErr: true},
		{name: "fragment is rejected", raw: "https://api.example.com/v1#section", wantErr: true},
		{name: "empty trailing fragment is rejected", raw: "https://api.example.com/#", wantErr: true},
		{name: "relative reference is rejected", raw: "/v1", wantErr: true},
		{name: "scheme-less authority is rejected", raw: "api.example.com", wantErr: true},
		{name: "empty is rejected", raw: "", wantErr: true},
		{name: "non-http scheme is rejected", raw: "urn:example:api", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange / Act
			err := domain.ValidateResourceIdentifier(tc.raw, tc.requireHTTPS)

			// Assert
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ValidateResourceIdentifier(%q, %v) = nil, want error", tc.raw, tc.requireHTTPS)
				}
				if !errors.Is(err, domain.ErrInvalidResourceIdentifier) {
					t.Fatalf("error = %v, want it to wrap ErrInvalidResourceIdentifier", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ValidateResourceIdentifier(%q, %v) returned unexpected error: %v", tc.raw, tc.requireHTTPS, err)
			}
		})
	}
}

// RFC 9728 §3.1 specifies PATH INSERTION, not suffixing: the well-known
// segment goes between the host and the resource's own path. This is the
// opposite of the intuitive `.../v1/.well-known/...` and is the single most
// common implementation error for this RFC, so it is pinned explicitly.
func TestWellKnownPath(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		resource string
		want     string
	}{
		{
			name:     "no path component",
			resource: "https://api.example.com",
			want:     "/.well-known/oauth-protected-resource",
		},
		{
			name:     "bare trailing slash is not a path component",
			resource: "https://api.example.com/",
			want:     "/.well-known/oauth-protected-resource",
		},
		{
			name:     "single path segment is inserted after the well-known segment",
			resource: "https://api.example.com/v1",
			want:     "/.well-known/oauth-protected-resource/v1",
		},
		{
			name:     "multiple path segments keep their order",
			resource: "https://api.example.com/v1/tickets",
			want:     "/.well-known/oauth-protected-resource/v1/tickets",
		},
		{
			name:     "query component is not part of the path",
			resource: "https://api.example.com/v1?tenant=acme",
			want:     "/.well-known/oauth-protected-resource/v1",
		},
		{
			name:     "localhost dev origin",
			resource: "http://localhost:8085",
			want:     "/.well-known/oauth-protected-resource",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange / Act
			got, err := domain.WellKnownPath(tc.resource)

			// Assert
			if err != nil {
				t.Fatalf("WellKnownPath(%q) returned unexpected error: %v", tc.resource, err)
			}
			if got != tc.want {
				t.Errorf("WellKnownPath(%q) = %q, want %q", tc.resource, got, tc.want)
			}
		})
	}
}

func TestWellKnownPath_RejectsInvalidResource(t *testing.T) {
	t.Parallel()

	// Arrange / Act
	_, err := domain.WellKnownPath("not a uri")

	// Assert
	if !errors.Is(err, domain.ErrInvalidResourceIdentifier) {
		t.Fatalf("error = %v, want it to wrap ErrInvalidResourceIdentifier", err)
	}
}

// MetadataURL is the value the WWW-Authenticate resource_metadata parameter
// carries (RFC 9728 §5.1) — the same path, absolute against the resource's
// own origin.
func TestMetadataURL(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		resource string
		want     string
	}{
		{
			name:     "origin only",
			resource: "https://api.example.com",
			want:     "https://api.example.com/.well-known/oauth-protected-resource",
		},
		{
			name:     "path is inserted, not suffixed",
			resource: "https://api.example.com/v1",
			want:     "https://api.example.com/.well-known/oauth-protected-resource/v1",
		},
		{
			name:     "port is preserved",
			resource: "http://localhost:8085",
			want:     "http://localhost:8085/.well-known/oauth-protected-resource",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange / Act
			got, err := domain.MetadataURL(tc.resource)

			// Assert
			if err != nil {
				t.Fatalf("MetadataURL(%q) returned unexpected error: %v", tc.resource, err)
			}
			if got != tc.want {
				t.Errorf("MetadataURL(%q) = %q, want %q", tc.resource, got, tc.want)
			}
		})
	}
}
