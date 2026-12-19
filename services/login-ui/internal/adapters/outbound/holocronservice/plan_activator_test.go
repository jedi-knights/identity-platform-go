package holocronservice_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jedi-knights/go-platform/apperrors"

	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/adapters/outbound/holocronservice"
	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/ports"
)

func baseRequest() ports.ProvisionRequest {
	return ports.ProvisionRequest{
		TenantID:        "7f3a8b00-0000-0000-0000-000000000001",
		BundleID:        "holocron-broker-pro",
		StripeSessionID: "cs_test_abc",
		Email:           "ops@acme.test",
	}
}

type recordedRequest struct {
	Path        string
	Method      string
	ContentType string
	Body        []byte
}

func serveSuccess(rec *recordedRequest) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.Path = r.URL.Path
		rec.Method = r.Method
		rec.ContentType = r.Header.Get("Content-Type")
		rec.Body, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"tenant_id":"7f3a8b00-0000-0000-0000-000000000001","oauth_client_id":"h-abc","oauth_client_secret_cleartext":"s3cret","wire_endpoint":"jk-holocron.fly.dev:9092","quota_profile":"pro","created":true}`))
	}))
}

func TestProvision_PostsExpectedShape(t *testing.T) {
	// Arrange
	rec := &recordedRequest{}
	srv := serveSuccess(rec)
	defer srv.Close()
	a := holocronservice.NewPlanActivator(srv.URL, srv.Client())

	// Act
	_, err := a.Provision(context.Background(), baseRequest())
	if err != nil {
		t.Fatalf("Provision: %v", err)
	}

	// Assert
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

func TestProvision_ProjectsHolocronSpecificFields(t *testing.T) {
	// Arrange
	rec := &recordedRequest{}
	srv := serveSuccess(rec)
	defer srv.Close()
	a := holocronservice.NewPlanActivator(srv.URL, srv.Client())

	// Act
	resp, err := a.Provision(context.Background(), baseRequest())
	if err != nil {
		t.Fatalf("Provision: %v", err)
	}

	// Assert — holocron's two extra fields (wire_endpoint, quota_profile)
	// land on the generic ProvisionResponse. cutline leaves these empty.
	assertResponseFields(t, resp, provisionResponseExpect{
		ServiceID:                  "holocron",
		Created:                    true,
		OAuthClientID:              "h-abc",
		OAuthClientSecretCleartext: "s3cret",
		WireEndpoint:               "jk-holocron.fly.dev:9092",
		QuotaProfile:               "pro",
	})
}

type provisionResponseExpect struct {
	ServiceID                  string
	Created                    bool
	OAuthClientID              string
	OAuthClientSecretCleartext string
	WireEndpoint               string
	QuotaProfile               string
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
	if got.WireEndpoint != want.WireEndpoint {
		t.Errorf("WireEndpoint = %q, want %q", got.WireEndpoint, want.WireEndpoint)
	}
	if got.QuotaProfile != want.QuotaProfile {
		t.Errorf("QuotaProfile = %q, want %q", got.QuotaProfile, want.QuotaProfile)
	}
}

func TestProvision_IdempotentReplayReturns200AndOmitsSecret(t *testing.T) {
	// Arrange
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"tenant_id":"7f3a8b00-0000-0000-0000-000000000001","oauth_client_id":"h-abc","wire_endpoint":"jk-holocron.fly.dev:9092","quota_profile":"pro","created":false}`))
	}))
	defer srv.Close()
	a := holocronservice.NewPlanActivator(srv.URL, srv.Client())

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
	if resp.WireEndpoint == "" {
		t.Error("WireEndpoint must round-trip on replay (customer still needs to know where to connect)")
	}
}

func TestProvision_MapsBackend400ToBadRequest(t *testing.T) {
	// Arrange
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_request","message":"unknown bundle_id: holocron-broker-bogus"}`))
	}))
	defer srv.Close()
	a := holocronservice.NewPlanActivator(srv.URL, srv.Client())

	// Act
	_, err := a.Provision(context.Background(), baseRequest())

	// Assert
	if !apperrors.IsBadRequest(err) {
		t.Errorf("expected BadRequest, got %v", err)
	}
}

func TestProvision_RejectsEmptyFieldsBeforeNetwork(t *testing.T) {
	// Arrange
	var called bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()
	a := holocronservice.NewPlanActivator(srv.URL, srv.Client())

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
	a := holocronservice.NewPlanActivator("http://example", http.DefaultClient)
	if a.ServiceID() != "holocron" {
		t.Errorf("ServiceID = %q, want holocron", a.ServiceID())
	}
	if holocronservice.ServiceID != "holocron" {
		t.Errorf("package const ServiceID = %q, want holocron", holocronservice.ServiceID)
	}
}
