package cutlineservice_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jedi-knights/go-platform/apperrors"

	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/adapters/outbound/cutlineservice"
	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/ports"
)

// baseRequest returns a fully-populated ProvisionRequest so each test
// mutates one field without re-specifying the rest.
func baseRequest() ports.ProvisionRequest {
	return ports.ProvisionRequest{
		TenantID:        "7f3a8b00-0000-0000-0000-000000000001",
		BundleID:        "cutline-tier-pro",
		StripeSessionID: "cs_test_abc",
		Email:           "ops@acme.test",
	}
}

// recordedRequest captures the one HTTP request the fake server sees.
// Extracted so the request-shape and response-shape tests don't both
// have to inline a handler closure.
type recordedRequest struct {
	Path        string
	Method      string
	ContentType string
	Body        []byte
}

// serveSuccess returns an httptest server that records the request
// and replies 201 with a full response body. Each test uses its own
// *recordedRequest so goroutine-level concurrency doesn't matter.
func serveSuccess(rec *recordedRequest) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.Path = r.URL.Path
		rec.Method = r.Method
		rec.ContentType = r.Header.Get("Content-Type")
		rec.Body, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"customer_id":"cust-1","oauth_client_id":"c-abc","oauth_client_secret_cleartext":"s3cret","plan_tier":"pro","created":true}`))
	}))
}

func TestProvision_PostsExpectedShape(t *testing.T) {
	// Arrange
	rec := &recordedRequest{}
	srv := serveSuccess(rec)
	defer srv.Close()
	a := cutlineservice.NewPlanActivator(srv.URL, srv.Client())

	// Act
	_, err := a.Provision(context.Background(), baseRequest())
	if err != nil {
		t.Fatalf("Provision: %v", err)
	}

	// Assert — HTTP method, path, content-type.
	if rec.Path != "/internal/provision" {
		t.Errorf("path = %q, want /internal/provision", rec.Path)
	}
	if rec.Method != http.MethodPost {
		t.Errorf("method = %q, want POST", rec.Method)
	}
	if rec.ContentType != "application/json" {
		t.Errorf("content-type = %q", rec.ContentType)
	}
	assertWireRequestFields(t, rec.Body, baseRequest())
}

// assertWireRequestFields asserts the four ADR-0005 §2 fields round-
// trip through JSON. Separated so each per-field check is its own
// assertion without inflating the parent test's gocyclo count.
func assertWireRequestFields(t *testing.T, body []byte, want ports.ProvisionRequest) {
	t.Helper()
	var wire map[string]string
	if err := json.Unmarshal(body, &wire); err != nil {
		t.Fatalf("body unmarshal: %v: %s", err, body)
	}
	for _, tc := range []struct {
		key, want string
	}{
		{"tenant_id", want.TenantID},
		{"bundle_id", want.BundleID},
		{"stripe_session_id", want.StripeSessionID},
		{"email", want.Email},
	} {
		if wire[tc.key] != tc.want {
			t.Errorf("%s = %q, want %q", tc.key, wire[tc.key], tc.want)
		}
	}
}

func TestProvision_ProjectsResponseFields(t *testing.T) {
	// Arrange
	rec := &recordedRequest{}
	srv := serveSuccess(rec)
	defer srv.Close()
	a := cutlineservice.NewPlanActivator(srv.URL, srv.Client())

	// Act
	resp, err := a.Provision(context.Background(), baseRequest())
	if err != nil {
		t.Fatalf("Provision: %v", err)
	}

	// Assert — every field cutline populates round-trips to the
	// generic port shape.
	assertResponseFields(t, resp, provisionResponseExpect{
		ServiceID:                  "cutline",
		Created:                    true,
		OAuthClientID:              "c-abc",
		OAuthClientSecretCleartext: "s3cret",
		PlanTier:                   "pro",
	})
}

type provisionResponseExpect struct {
	ServiceID                  string
	Created                    bool
	OAuthClientID              string
	OAuthClientSecretCleartext string
	PlanTier                   string
}

func assertResponseFields(t *testing.T, got *ports.ProvisionResponse, want provisionResponseExpect) {
	t.Helper()
	if got.ServiceID != want.ServiceID {
		t.Errorf("ServiceID = %q, want %q", got.ServiceID, want.ServiceID)
	}
	if got.Created != want.Created {
		t.Errorf("Created = %v, want %v", got.Created, want.Created)
	}
	if got.OAuthClientID != want.OAuthClientID {
		t.Errorf("OAuthClientID = %q, want %q", got.OAuthClientID, want.OAuthClientID)
	}
	if got.OAuthClientSecretCleartext != want.OAuthClientSecretCleartext {
		t.Errorf("OAuthClientSecretCleartext = %q, want %q", got.OAuthClientSecretCleartext, want.OAuthClientSecretCleartext)
	}
	if got.PlanTier != want.PlanTier {
		t.Errorf("PlanTier = %q, want %q", got.PlanTier, want.PlanTier)
	}
}

func TestProvision_IdempotentReplayReturns200AndOmitsSecret(t *testing.T) {
	// Arrange — replay body has `created:false` and no secret.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"customer_id":"cust-1","oauth_client_id":"c-abc","plan_tier":"pro","created":false}`))
	}))
	defer srv.Close()
	a := cutlineservice.NewPlanActivator(srv.URL, srv.Client())

	// Act
	resp, err := a.Provision(context.Background(), baseRequest())

	// Assert
	if err != nil {
		t.Fatalf("Provision: %v", err)
	}
	if resp.Created {
		t.Error("expected Created=false on idempotent replay")
	}
	if resp.OAuthClientSecretCleartext != "" {
		t.Error("replay must NOT return the one-time secret")
	}
	if resp.OAuthClientID != "c-abc" {
		t.Errorf("OAuthClientID still returned on replay: got %q", resp.OAuthClientID)
	}
}

func TestProvision_MapsBackend400ToBadRequest(t *testing.T) {
	// Arrange
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_request","message":"unknown bundle_id: cutline-tier-bogus"}`))
	}))
	defer srv.Close()
	a := cutlineservice.NewPlanActivator(srv.URL, srv.Client())

	// Act
	_, err := a.Provision(context.Background(), baseRequest())

	// Assert — cutline's 400 maps to apperrors.BadRequest + the
	// backend message is included so the operator sees the reason.
	if !apperrors.IsBadRequest(err) {
		t.Errorf("expected BadRequest, got %v", err)
	}
	if err == nil || !containsString(err.Error(), "unknown bundle_id") {
		t.Errorf("error = %v; expected backend message included", err)
	}
}

func TestProvision_MapsBackend500ToInternal(t *testing.T) {
	// Arrange
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"server_error","message":"internal error"}`))
	}))
	defer srv.Close()
	a := cutlineservice.NewPlanActivator(srv.URL, srv.Client())

	// Act
	_, err := a.Provision(context.Background(), baseRequest())

	// Assert
	if err == nil {
		t.Fatal("expected error on 500")
	}
	if apperrors.IsBadRequest(err) || apperrors.IsNotFound(err) {
		t.Errorf("500 must not map to BadRequest/NotFound; got %v", err)
	}
}

func TestProvision_RejectsEmptyFieldsBeforeNetwork(t *testing.T) {
	// Arrange — httptest.Server records whether the handler ran so
	// we can assert the request was short-circuited pre-network.
	var called bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()
	a := cutlineservice.NewPlanActivator(srv.URL, srv.Client())

	for _, tc := range []struct {
		name   string
		mutate func(*ports.ProvisionRequest)
	}{
		{"empty tenant_id", func(r *ports.ProvisionRequest) { r.TenantID = "" }},
		{"empty bundle_id", func(r *ports.ProvisionRequest) { r.BundleID = "" }},
		{"empty stripe_session_id", func(r *ports.ProvisionRequest) { r.StripeSessionID = "" }},
		{"empty email", func(r *ports.ProvisionRequest) { r.Email = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called = false
			req := baseRequest()
			tc.mutate(&req)
			_, err := a.Provision(context.Background(), req)
			if !apperrors.IsBadRequest(err) {
				t.Errorf("expected BadRequest for %s, got %v", tc.name, err)
			}
			if called {
				t.Errorf("network called for %s; validation should short-circuit", tc.name)
			}
		})
	}
}

func TestServiceID_IsStable(t *testing.T) {
	a := cutlineservice.NewPlanActivator("http://example", http.DefaultClient)
	if a.ServiceID() != "cutline" {
		t.Errorf("ServiceID = %q, want cutline", a.ServiceID())
	}
	if cutlineservice.ServiceID != "cutline" {
		t.Errorf("package const ServiceID = %q, want cutline", cutlineservice.ServiceID)
	}
}

// containsString is a stdlib-only substring check so the tests don't
// depend on strings.Contains from a separate import. Load-bearing
// against the apperror-message assertion above.
func containsString(haystack, needle string) bool {
	return len(haystack) >= len(needle) && (func() bool {
		for i := 0; i+len(needle) <= len(haystack); i++ {
			if haystack[i:i+len(needle)] == needle {
				return true
			}
		}
		return false
	})()
}
