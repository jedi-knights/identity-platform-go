package entitlementsservice_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jedi-knights/go-platform/apperrors"

	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/adapters/outbound/entitlementsservice"
	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/ports"
)

// baseProvisionRequest returns a fully-populated request so each test
// mutates one field without re-specifying the rest.
func baseProvisionRequest() ports.ProvisionRequest {
	return ports.ProvisionRequest{
		TenantID:        "acc-1",
		BundleID:        "oauth-pro",
		StripeSessionID: "cs_test_abc",
		Email:           "ops@acme.test",
	}
}

func TestServiceProvisionerBridge_RouteTranslation(t *testing.T) {
	// Arrange — bridge translates ProvisionRequest into the existing
	// ActivatePlan POST, so the server sees the original
	// entitlements-service shape rather than the generic port's.
	var gotPath string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"plan_tier":"pro"}`))
	}))
	defer srv.Close()
	bridge := entitlementsservice.NewServiceProvisionerBridge(
		entitlementsservice.NewPlanActivator(srv.URL, srv.Client()),
	)

	// Act
	resp, err := bridge.Provision(context.Background(), baseProvisionRequest())
	if err != nil {
		t.Fatalf("Provision: %v", err)
	}

	// Assert — URL path carries TenantID as account_id, body carries
	// BundleID as plan_code + StripeSessionID as lago_subscription_id.
	if gotPath != "/accounts/acc-1/plans" {
		t.Errorf("path = %q, want /accounts/acc-1/plans", gotPath)
	}
	var wire map[string]string
	if err := json.Unmarshal(gotBody, &wire); err != nil {
		t.Fatalf("body unmarshal: %v: %s", err, gotBody)
	}
	if wire["plan_code"] != "oauth-pro" {
		t.Errorf("plan_code = %q, want oauth-pro", wire["plan_code"])
	}
	if wire["lago_subscription_id"] != "cs_test_abc" {
		t.Errorf("lago_subscription_id = %q, want cs_test_abc", wire["lago_subscription_id"])
	}
	assertBridgeResponseFields(t, resp)
}

func assertBridgeResponseFields(t *testing.T, resp *ports.ProvisionResponse) {
	t.Helper()
	if resp.ServiceID != "entitlements" {
		t.Errorf("ServiceID = %q, want entitlements", resp.ServiceID)
	}
	if !resp.Created {
		t.Error("Created should default to true (ActivatePlan does not yet report the flag)")
	}
	if resp.PlanTier != "pro" {
		t.Errorf("PlanTier = %q, want pro", resp.PlanTier)
	}
}

func TestServiceProvisionerBridge_RejectsEmptyTenantID(t *testing.T) {
	bridge := entitlementsservice.NewServiceProvisionerBridge(
		entitlementsservice.NewPlanActivator("http://unused", http.DefaultClient),
	)
	req := baseProvisionRequest()
	req.TenantID = ""

	_, err := bridge.Provision(context.Background(), req)
	if !apperrors.IsBadRequest(err) {
		t.Errorf("expected BadRequest, got %v", err)
	}
}

func TestServiceProvisionerBridge_RejectsEmptyBundleID(t *testing.T) {
	bridge := entitlementsservice.NewServiceProvisionerBridge(
		entitlementsservice.NewPlanActivator("http://unused", http.DefaultClient),
	)
	req := baseProvisionRequest()
	req.BundleID = ""

	_, err := bridge.Provision(context.Background(), req)
	if !apperrors.IsBadRequest(err) {
		t.Errorf("expected BadRequest, got %v", err)
	}
}

func TestServiceProvisionerBridge_PanicsOnNilActivator(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Error("expected panic on nil activator")
		}
	}()
	_ = entitlementsservice.NewServiceProvisionerBridge(nil)
}

func TestServiceProvisionerBridge_ServiceIDIsStable(t *testing.T) {
	bridge := entitlementsservice.NewServiceProvisionerBridge(
		entitlementsservice.NewPlanActivator("http://unused", http.DefaultClient),
	)
	if bridge.ServiceID() != "entitlements" {
		t.Errorf("ServiceID = %q, want entitlements", bridge.ServiceID())
	}
	if entitlementsservice.ServiceID != "entitlements" {
		t.Errorf("package const ServiceID = %q, want entitlements", entitlementsservice.ServiceID)
	}
}
