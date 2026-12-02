//go:build unit

package application_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/ocrosby/identity-platform-go/services/auth-server/internal/application"
	"github.com/ocrosby/identity-platform-go/services/auth-server/internal/domain"
)

// ADR-0030: the resolver turns a syntactically-valid `resource` request into
// the audience an issued token carries, rejecting anything this deployment
// does not recognise with invalid_target (RFC 8707 §2).
func TestResourceResolver_Resolve(t *testing.T) {
	t.Parallel()

	allowed := []string{"https://a.example.com", "https://b.example.com"}

	tests := []struct {
		name      string
		allowed   []string
		fallback  []string
		requested []string
		want      []string
		wantErr   bool
	}{
		{
			name:      "no resource requested falls back to the deployment audience",
			allowed:   allowed,
			fallback:  []string{"https://aud.example.com"},
			requested: nil,
			want:      []string{"https://aud.example.com"},
		},
		{
			name:      "a single allowed resource becomes the audience",
			allowed:   allowed,
			fallback:  []string{"https://aud.example.com"},
			requested: []string{"https://a.example.com"},
			want:      []string{"https://a.example.com"},
		},
		{
			name:      "several allowed resources all become the audience",
			allowed:   allowed,
			fallback:  []string{"https://aud.example.com"},
			requested: allowed,
			want:      allowed,
		},
		{
			name:      "an unrecognised resource is invalid_target",
			allowed:   allowed,
			fallback:  []string{"https://aud.example.com"},
			requested: []string{"https://evil.example.com"},
			wantErr:   true,
		},
		{
			name:      "one unrecognised resource rejects the whole request",
			allowed:   allowed,
			fallback:  []string{"https://aud.example.com"},
			requested: []string{"https://a.example.com", "https://evil.example.com"},
			wantErr:   true,
		},
		{
			// A deployment that configured no allow-list and no audience has
			// told the server about no resource server at all.
			name:      "nothing askable rejects any request",
			allowed:   nil,
			fallback:  nil,
			requested: []string{"https://a.example.com"},
			wantErr:   true,
		},
		{
			name:      "nothing askable still permits an absent parameter",
			allowed:   nil,
			fallback:  nil,
			requested: nil,
			want:      nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange
			r := application.NewResourceResolver(tc.allowed, tc.fallback)

			// Act
			got, err := r.Resolve(tc.requested)

			// Assert
			if tc.wantErr {
				if err == nil {
					t.Fatalf("Resolve(%q) = %q, want error", tc.requested, got)
				}
				if !errors.Is(err, domain.ErrInvalidTarget) {
					t.Fatalf("error = %v, want it to wrap domain.ErrInvalidTarget", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Resolve(%q) returned unexpected error: %v", tc.requested, err)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("Resolve(%q) = %q, want %q", tc.requested, got, tc.want)
			}
		})
	}
}

// ResolveWithin is the path used by grants that redeem a prior grant: narrow
// against what was originally authorized first, then check the allow-list.
func TestResourceResolver_ResolveWithin(t *testing.T) {
	t.Parallel()

	allowed := []string{"https://a.example.com", "https://b.example.com"}

	tests := []struct {
		name      string
		granted   []string
		requested []string
		want      []string
		wantErr   bool
	}{
		{
			name:      "no request inherits the grant's resources",
			granted:   []string{"https://a.example.com"},
			requested: nil,
			want:      []string{"https://a.example.com"},
		},
		{
			name:      "narrowing to a subset of the grant is permitted",
			granted:   allowed,
			requested: []string{"https://b.example.com"},
			want:      []string{"https://b.example.com"},
		},
		{
			// Widening at redemption is the attack this blocks: the resource
			// is allowed by the deployment but was never part of this grant.
			name:      "a deployment-allowed resource outside the grant is rejected",
			granted:   []string{"https://a.example.com"},
			requested: []string{"https://b.example.com"},
			wantErr:   true,
		},
		{
			name:      "a grant that bound no resource falls back",
			granted:   nil,
			requested: nil,
			want:      []string{"https://aud.example.com"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange
			r := application.NewResourceResolver(allowed, []string{"https://aud.example.com"})

			// Act
			got, err := r.ResolveWithin(tc.granted, tc.requested)

			// Assert
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ResolveWithin(%q, %q) = %q, want error", tc.granted, tc.requested, got)
				}
				if !errors.Is(err, domain.ErrInvalidTarget) {
					t.Fatalf("error = %v, want it to wrap domain.ErrInvalidTarget", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ResolveWithin returned unexpected error: %v", err)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("ResolveWithin(%q, %q) = %q, want %q", tc.granted, tc.requested, got, tc.want)
			}
		})
	}
}
