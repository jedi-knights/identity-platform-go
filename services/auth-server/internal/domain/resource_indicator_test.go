//go:build unit

package domain_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/ocrosby/identity-platform-go/services/auth-server/internal/domain"
)

// RFC 8707 §2 syntax rules, exercised through ParseResourceIndicators only.
func TestParseResourceIndicators(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		input   []string
		want    []string
		wantErr bool
	}{
		{
			name:  "absent parameter yields no resources",
			input: nil,
			want:  nil,
		},
		{
			name:  "single absolute URI",
			input: []string{"https://api.example.com"},
			want:  []string{"https://api.example.com"},
		},
		{
			name:  "absolute URI with path",
			input: []string{"https://api.example.com/v1/tickets"},
			want:  []string{"https://api.example.com/v1/tickets"},
		},
		{
			// RFC 8707 §2 permits a query component while discouraging it.
			name:  "query component is permitted",
			input: []string{"https://api.example.com/v1?tenant=acme"},
			want:  []string{"https://api.example.com/v1?tenant=acme"},
		},
		{
			// ADR-0004's dev fallback serves resource servers on localhost.
			name:  "http localhost is permitted for dev",
			input: []string{"http://localhost:9084"},
			want:  []string{"http://localhost:9084"},
		},
		{
			name:  "multiple distinct resources preserve order",
			input: []string{"https://b.example.com", "https://a.example.com"},
			want:  []string{"https://b.example.com", "https://a.example.com"},
		},
		{
			name:  "exact duplicates collapse to first occurrence",
			input: []string{"https://a.example.com", "https://a.example.com"},
			want:  []string{"https://a.example.com"},
		},
		{
			name:    "fragment is rejected",
			input:   []string{"https://api.example.com/v1#section"},
			wantErr: true,
		},
		{
			// RFC 3986 treats a trailing "#" as a (empty) fragment component.
			name:    "empty trailing fragment is rejected",
			input:   []string{"https://api.example.com/#"},
			wantErr: true,
		},
		{
			name:    "relative reference is rejected",
			input:   []string{"/v1/tickets"},
			wantErr: true,
		},
		{
			name:    "scheme-less authority is rejected",
			input:   []string{"api.example.com"},
			wantErr: true,
		},
		{
			name:    "explicitly empty value is rejected",
			input:   []string{""},
			wantErr: true,
		},
		{
			name:    "one bad value rejects the whole request",
			input:   []string{"https://good.example.com", "not a uri"},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := domain.ParseResourceIndicators(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ParseResourceIndicators(%q) = %q, want error", tc.input, got)
				}
				if !errors.Is(err, domain.ErrInvalidTarget) {
					t.Fatalf("error = %v, want it to wrap ErrInvalidTarget", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseResourceIndicators(%q) returned unexpected error: %v", tc.input, err)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("ParseResourceIndicators(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

// NarrowResources is the algebra every grant uses to resolve a token's
// audience from what the grant carries and what the request asked for.
func TestNarrowResources(t *testing.T) {
	t.Parallel()

	granted := []string{"https://a.example.com", "https://b.example.com"}

	tests := []struct {
		name      string
		granted   []string
		requested []string
		want      []string
		wantErr   bool
	}{
		{
			name:      "no request inherits the full granted set",
			granted:   granted,
			requested: nil,
			want:      granted,
		},
		{
			name:      "request for a strict subset narrows to it",
			granted:   granted,
			requested: []string{"https://b.example.com"},
			want:      []string{"https://b.example.com"},
		},
		{
			name:      "request for the whole set is permitted",
			granted:   granted,
			requested: granted,
			want:      granted,
		},
		{
			name:      "request outside the grant is rejected",
			granted:   granted,
			requested: []string{"https://c.example.com"},
			wantErr:   true,
		},
		{
			name:      "partially valid request is rejected whole",
			granted:   granted,
			requested: []string{"https://a.example.com", "https://c.example.com"},
			wantErr:   true,
		},
		{
			// A grant that bound no resource cannot be narrowed to one at
			// redemption — that would be widening, not narrowing.
			name:      "empty grant cannot be narrowed to a resource",
			granted:   nil,
			requested: []string{"https://a.example.com"},
			wantErr:   true,
		},
		{
			name:      "empty grant with no request stays empty",
			granted:   nil,
			requested: nil,
			want:      nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := domain.NarrowResources(tc.granted, tc.requested)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("NarrowResources(%q, %q) = %q, want error", tc.granted, tc.requested, got)
				}
				if !errors.Is(err, domain.ErrInvalidTarget) {
					t.Fatalf("error = %v, want it to wrap ErrInvalidTarget", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("NarrowResources returned unexpected error: %v", err)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("NarrowResources(%q, %q) = %q, want %q", tc.granted, tc.requested, got, tc.want)
			}
		})
	}
}
