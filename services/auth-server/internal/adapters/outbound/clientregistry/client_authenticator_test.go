package clientregistry_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jedi-knights/go-platform/apperrors"

	"github.com/ocrosby/identity-platform-go/services/auth-server/internal/adapters/outbound/clientregistry"
)

func TestClientAuthenticator_Authenticate_Success(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/clients/validate":
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]bool{"valid": true})
		case "/clients/my-client":
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{
				"client_id":     "my-client",
				"name":          "My Client",
				"scopes":        []string{"read", "write"},
				"redirect_uris": []string{},
				"grant_types":   []string{"client_credentials"},
				"active":        true,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	auth := clientregistry.NewClientAuthenticator(srv.URL, srv.Client())
	client, err := auth.Authenticate(context.Background(), "my-client", "my-secret")
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if client.ID != "my-client" {
		t.Errorf("ID: got %q, want %q", client.ID, "my-client")
	}
	if len(client.Scopes) != 2 {
		t.Errorf("Scopes: got %v, want [read write]", client.Scopes)
	}
}

// TestClientAuthenticator_Lookup_CopiesJWKSURI covers the RFC 7591 §2
// jwks_uri field (ADR-0023) — Lookup is the path application.ClientAssertionValidator
// uses to resolve where a client's public key lives.
func TestClientAuthenticator_Lookup_CopiesJWKSURI(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/clients/jwt-bearer-client" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"client_id":     "jwt-bearer-client",
			"name":          "JWT-Bearer Client",
			"grant_types":   []string{"client_credentials"},
			"active":        true,
			"jwks_uri":      "https://client.example.com/.well-known/jwks.json",
			"redirect_uris": []string{},
		})
	}))
	defer srv.Close()

	auth := clientregistry.NewClientAuthenticator(srv.URL, srv.Client())
	client, err := auth.Lookup(context.Background(), "jwt-bearer-client")
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if client.JWKSURI != "https://client.example.com/.well-known/jwks.json" {
		t.Errorf("JWKSURI = %q", client.JWKSURI)
	}
}

// TestClientAuthenticator_Authenticate_PropagatesTrustedIssuerCert covers
// RFC 7522 (ADR-0026): the client's registered SAML trusted-issuer
// certificate must reach domain.Client so SAMLBearerStrategy can validate
// assertion signatures against it.
func TestClientAuthenticator_Authenticate_PropagatesTrustedIssuerCert(t *testing.T) {
	const certPEM = "-----BEGIN CERTIFICATE-----\ntest-cert-value\n-----END CERTIFICATE-----"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/clients/validate":
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]bool{"valid": true})
		case "/clients/saml-client":
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{
				"client_id":           "saml-client",
				"name":                "SAML Client",
				"scopes":              []string{"read"},
				"redirect_uris":       []string{},
				"grant_types":         []string{"urn:ietf:params:oauth:grant-type:saml2-bearer"},
				"active":              true,
				"trusted_issuer_cert": certPEM,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	auth := clientregistry.NewClientAuthenticator(srv.URL, srv.Client())
	client, err := auth.Authenticate(context.Background(), "saml-client", "my-secret")
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if client.TrustedIssuerCert != certPEM {
		t.Errorf("TrustedIssuerCert: got %q, want %q", client.TrustedIssuerCert, certPEM)
	}
}

func TestClientAuthenticator_Authenticate_InvalidCredentials(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]bool{"valid": false})
	}))
	defer srv.Close()

	auth := clientregistry.NewClientAuthenticator(srv.URL, srv.Client())
	_, err := auth.Authenticate(context.Background(), "my-client", "wrong-secret")
	if err == nil {
		t.Fatal("expected error for invalid credentials, got nil")
	}
}

// TestClientAuthenticator_Authenticate_InvalidCredentials_HTTP401 verifies that
// a 401 from client-registry-service (the new contract) is mapped to ErrCodeUnauthorized,
// not ErrCodeInternal. A 401 is a known credential rejection, not a server failure.
func TestClientAuthenticator_Authenticate_InvalidCredentials_HTTP401(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	auth := clientregistry.NewClientAuthenticator(srv.URL, srv.Client())
	_, err := auth.Authenticate(context.Background(), "my-client", "wrong-secret")
	if err == nil {
		t.Fatal("expected error for invalid credentials, got nil")
	}

	var ae *apperrors.AppError
	if !errors.As(err, &ae) {
		t.Fatalf("expected *apperrors.AppError, got %T: %v", err, err)
	}
	if ae.Code() != apperrors.ErrCodeUnauthorized {
		t.Errorf("expected error code %s, got %s", apperrors.ErrCodeUnauthorized, ae.Code())
	}
}

func TestClientAuthenticator_Authenticate_ServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	auth := clientregistry.NewClientAuthenticator(srv.URL, srv.Client())
	_, err := auth.Authenticate(context.Background(), "my-client", "secret")
	if err == nil {
		t.Fatal("expected error for server error, got nil")
	}
}

func TestClientAuthenticator_Authenticate_ClientNotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/clients/validate":
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]bool{"valid": true})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	auth := clientregistry.NewClientAuthenticator(srv.URL, srv.Client())
	_, err := auth.Authenticate(context.Background(), "ghost-client", "secret")
	if err == nil {
		t.Fatal("expected error when client metadata not found, got nil")
	}
}

// recordPath answers every request with a minimal client document and records
// the raw, still-escaped path the registry actually received.
func recordPath(t *testing.T, got *string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*got = r.URL.EscapedPath()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"client_id":   "whatever",
			"grant_types": []string{"client_credentials"},
			"active":      true,
		})
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestClientAuthenticator_Lookup_EscapesClientIDPathSegment pins the client_id
// into exactly one path segment of GET /clients/{id}.
//
// Today's identifiers are generated hex, so plain concatenation happens to be
// safe. It stops being safe the moment an identifier can contain a separator —
// which is precisely what a Client Identifier URL is (ADR-0032) — and the
// failure mode is not a 404 but a request to a *different registry route*.
func TestClientAuthenticator_Lookup_EscapesClientIDPathSegment(t *testing.T) {
	tests := []struct {
		name     string
		clientID string
		wantPath string
	}{
		{
			name:     "generated hex identifier is unchanged",
			clientID: "a1b2c3d4e5f60718",
			wantPath: "/clients/a1b2c3d4e5f60718",
		},
		{
			name:     "client identifier URL survives as one segment",
			clientID: "https://app.example.com/client",
			wantPath: "/clients/https:%2F%2Fapp.example.com%2Fclient",
		},
		{
			name:     "traversal cannot reach another route",
			clientID: "../clients/validate",
			wantPath: "/clients/..%2Fclients%2Fvalidate",
		},
		{
			name:     "query separator cannot be injected",
			clientID: "abc?active=false",
			wantPath: "/clients/abc%3Factive=false",
		},
		{
			name:     "fragment separator cannot be injected",
			clientID: "abc#frag",
			wantPath: "/clients/abc%23frag",
		},
		{
			name:     "space is encoded",
			clientID: "two words",
			wantPath: "/clients/two%20words",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Arrange
			var gotPath string
			srv := recordPath(t, &gotPath)
			auth := clientregistry.NewClientAuthenticator(srv.URL, srv.Client())

			// Act
			if _, err := auth.Lookup(context.Background(), tc.clientID); err != nil {
				t.Fatalf("Lookup(%q): %v", tc.clientID, err)
			}

			// Assert
			if gotPath != tc.wantPath {
				t.Errorf("registry received path %q, want %q", gotPath, tc.wantPath)
			}
		})
	}
}
