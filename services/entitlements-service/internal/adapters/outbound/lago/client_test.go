package lago_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/adapters/outbound/lago"
	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/ports"
)

// recordedRequest captures what the Lago client sent so each test can
// assert on the exact method / path / headers / body shape. The field
// set is deliberately small — any Lago-request detail the tests care
// about today is representable here; a future assertion can grow it
// without churning the whole test harness.
type recordedRequest struct {
	Method string
	Path   string
	Auth   string
	Body   map[string]any
}

// newFakeLago starts an httptest server that captures the request,
// returns the canned response, and populates the pointer the caller
// passes in. Each test gets a dedicated server for isolation.
func newFakeLago(t *testing.T, status int, response string, got *recordedRequest) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Method = r.Method
		got.Path = r.URL.Path
		got.Auth = r.Header.Get("Authorization")
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&got.Body)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(response))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// assertRequestShape fails unless the captured request matches the
// expected method/path and carries Bearer k-test. Extracted so each
// happy-path test's assertion block stays inside the gocyclo budget.
func assertRequestShape(t *testing.T, got recordedRequest, wantMethod, wantPath string) {
	t.Helper()
	if got.Method != wantMethod || got.Path != wantPath {
		t.Errorf("request = %s %s, want %s %s", got.Method, got.Path, wantMethod, wantPath)
	}
	if got.Auth != "Bearer k-test" {
		t.Errorf("auth header = %q, want Bearer k-test", got.Auth)
	}
}

// bodyField fails the test unless got.Body carries a nested object at
// key with a child field matching want.
func bodyField(t *testing.T, got recordedRequest, key, field string, want any) {
	t.Helper()
	obj, ok := got.Body[key].(map[string]any)
	if !ok {
		t.Fatalf("body missing %s object: %+v", key, got.Body)
	}
	if obj[field] != want {
		t.Errorf("%s.%s = %v, want %v", key, field, obj[field], want)
	}
}

func TestClient_UpsertCustomer_HappyPath(t *testing.T) {
	// Arrange
	var got recordedRequest
	srv := newFakeLago(t, http.StatusOK, `{"customer":{"lago_id":"lago-abc"}}`, &got)
	c := lago.NewClient(srv.URL, "k-test", srv.Client())

	// Act
	id, err := c.UpsertCustomer(context.Background(), "acc-123", "Trial User", "u@example.com")

	// Assert
	if err != nil {
		t.Fatalf("UpsertCustomer: %v", err)
	}
	if id != "lago-abc" {
		t.Errorf("lago id = %q, want lago-abc", id)
	}
	assertRequestShape(t, got, http.MethodPost, "/api/v1/customers")
	bodyField(t, got, "customer", "external_id", "acc-123")
}

func TestClient_UpsertCustomer_EmptyExternalIDRejected(t *testing.T) {
	// Arrange — no server because the validation short-circuits the HTTP call.
	c := lago.NewClient("http://unused", "k-test", http.DefaultClient)

	// Act
	_, err := c.UpsertCustomer(context.Background(), "", "Trial User", "u@example.com")

	// Assert
	if err == nil {
		t.Fatal("expected error on empty external_customer_id")
	}
}

func TestClient_UpsertCustomer_ServerErrorSurfaces(t *testing.T) {
	// Arrange
	var got recordedRequest
	srv := newFakeLago(t, http.StatusInternalServerError, `{"error":"boom"}`, &got)
	c := lago.NewClient(srv.URL, "k-test", srv.Client())

	// Act
	_, err := c.UpsertCustomer(context.Background(), "acc-123", "", "")

	// Assert
	if err == nil {
		t.Fatal("expected error on 500 response")
	}
}

func TestClient_UpsertSubscription_PinsTrialEndedAt(t *testing.T) {
	// Arrange
	var got recordedRequest
	srv := newFakeLago(t, http.StatusOK, `{"subscription":{"lago_id":"lago-sub-1"}}`, &got)
	c := lago.NewClient(srv.URL, "k-test", srv.Client())
	trialEnd := time.Date(2027, 1, 8, 12, 0, 0, 0, time.UTC)
	subAt := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

	// Act
	id, err := c.UpsertSubscription(context.Background(), ports.UpsertSubscriptionInput{
		ExternalCustomerID:     "acc-123",
		ExternalSubscriptionID: "ap-123",
		PlanCode:               "aurora-pro",
		SubscriptionAt:         subAt,
		TrialEndedAt:           trialEnd,
	})

	// Assert
	if err != nil {
		t.Fatalf("UpsertSubscription: %v", err)
	}
	if id != "lago-sub-1" {
		t.Errorf("lago id = %q, want lago-sub-1", id)
	}
	bodyField(t, got, "subscription", "trial_ended_at", "2027-01-08T12:00:00Z")
	bodyField(t, got, "subscription", "subscription_at", "2027-01-01T12:00:00Z")
}

func TestClient_UpsertSubscription_ZeroTimesOmitted(t *testing.T) {
	// Arrange — zero-value times must omit the corresponding JSON
	// field so Lago falls back to the plan's default trial_period.
	var got recordedRequest
	srv := newFakeLago(t, http.StatusOK, `{"subscription":{"lago_id":"lago-sub-1"}}`, &got)
	c := lago.NewClient(srv.URL, "k-test", srv.Client())

	// Act
	_, err := c.UpsertSubscription(context.Background(), ports.UpsertSubscriptionInput{
		ExternalCustomerID:     "acc-123",
		ExternalSubscriptionID: "ap-123",
		PlanCode:               "aurora-pro",
	})

	// Assert
	if err != nil {
		t.Fatalf("UpsertSubscription: %v", err)
	}
	sub, _ := got.Body["subscription"].(map[string]any)
	if _, present := sub["trial_ended_at"]; present {
		t.Error("trial_ended_at must be omitted when zero-time; got present")
	}
	if _, present := sub["subscription_at"]; present {
		t.Error("subscription_at must be omitted when zero-time; got present")
	}
}

func TestClient_GeneratePortalURL_HappyPath(t *testing.T) {
	// Arrange
	var got recordedRequest
	srv := newFakeLago(t, http.StatusOK,
		`{"customer":{"portal_url":"https://lago.test/portal/acc-123?token=sig"}}`, &got)
	c := lago.NewClient(srv.URL, "k-test", srv.Client())

	// Act
	url, err := c.GeneratePortalURL(context.Background(), "acc-123")

	// Assert
	if err != nil {
		t.Fatalf("GeneratePortalURL: %v", err)
	}
	if url != "https://lago.test/portal/acc-123?token=sig" {
		t.Errorf("url = %q, want https://lago.test/portal/acc-123?token=sig", url)
	}
	assertRequestShape(t, got, http.MethodGet, "/api/v1/customers/acc-123/portal_url")
}

func TestClient_GeneratePortalURL_EmptyBodyIsError(t *testing.T) {
	// Arrange — Lago returning an empty portal_url is a service bug
	// but the adapter must surface it as an error, not silently emit
	// an empty string the handler would then redirect to.
	var got recordedRequest
	srv := newFakeLago(t, http.StatusOK, `{"customer":{"portal_url":""}}`, &got)
	c := lago.NewClient(srv.URL, "k-test", srv.Client())

	// Act
	_, err := c.GeneratePortalURL(context.Background(), "acc-123")

	// Assert
	if err == nil {
		t.Fatal("expected error when portal_url is empty")
	}
}
