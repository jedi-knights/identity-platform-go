package entitlementsservice_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ocrosby/identity-platform-go/services/auth-server/internal/adapters/outbound/entitlementsservice"
	"github.com/ocrosby/identity-platform-go/services/auth-server/internal/domain"
)

// assertAuroraTrialingEntitlement fails the test unless the fetched
// map carries the exact entitlement the fixture advertises. Extracted
// so the parent test stays below gocyclo 7 even with the full set of
// field-level assertions.
func assertAuroraTrialingEntitlement(t *testing.T, got map[string]domain.EntitlementClaim) {
	t.Helper()
	aurora, ok := got["aurora"]
	if !ok {
		t.Fatalf("missing aurora entitlement: %+v", got)
	}
	if aurora.Status != "trialing" {
		t.Errorf("status = %q, want trialing", aurora.Status)
	}
	if aurora.TrialEndsAt != "2027-01-08T12:00:00.000Z" {
		t.Errorf("trial_ends_at = %q, want 2027-01-08T12:00:00.000Z", aurora.TrialEndsAt)
	}
	if len(aurora.Bundles) != 1 || aurora.Bundles[0] != "aurora-core" {
		t.Errorf("bundles = %v, want [aurora-core]", aurora.Bundles)
	}
}

const entitlementsFixture = `{
  "user_id": "u-1",
  "apps": {
    "aurora": {
      "app_code": "aurora",
      "account_id": "acc-1",
      "seat_id": "seat-1",
      "plan_code": "aurora-pro",
      "tier": "addon",
      "status": "trialing",
      "trial_ends_at": "2027-01-08T12:00:00.000Z",
      "lago_subscription_id": "",
      "bundles": ["aurora-core"]
    }
  }
}`

func TestUserEntitlementsFetcher_ReturnsPerAppMap(t *testing.T) {
	// Arrange
	var gotHeader, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Get("X-Requester-User-ID")
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(entitlementsFixture))
	}))
	defer srv.Close()
	f := entitlementsservice.NewUserEntitlementsFetcher(srv.URL, srv.Client())

	// Act
	got, err := f.GetUserEntitlements(context.Background(), "u-1")

	// Assert
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotHeader != "u-1" {
		t.Errorf("X-Requester-User-ID = %q, want u-1", gotHeader)
	}
	if gotPath != "/users/u-1/entitlements" {
		t.Errorf("path = %q, want /users/u-1/entitlements", gotPath)
	}
	assertAuroraTrialingEntitlement(t, got)
}

// TestUserEntitlementsFetcher_EmptyAppsReturnsNil keeps the nil-is-
// omit contract the strategy depends on: the only distinction between
// "no entitlements" and "fetcher unwired" is the error return, both
// omit the claim on the wire.
func TestUserEntitlementsFetcher_EmptyAppsReturnsNil(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"user_id":"u-1","apps":{}}`))
	}))
	defer srv.Close()
	f := entitlementsservice.NewUserEntitlementsFetcher(srv.URL, srv.Client())

	got, err := f.GetUserEntitlements(context.Background(), "u-1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != nil {
		t.Errorf("got %v, want nil for empty apps", got)
	}
}

func TestUserEntitlementsFetcher_ServerErrorSurfaces(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	f := entitlementsservice.NewUserEntitlementsFetcher(srv.URL, srv.Client())

	if _, err := f.GetUserEntitlements(context.Background(), "u-1"); err == nil {
		t.Fatal("expected error on 500 response")
	}
}

func TestUserEntitlementsFetcher_MalformedJSONSurfaces(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`not json`))
	}))
	defer srv.Close()
	f := entitlementsservice.NewUserEntitlementsFetcher(srv.URL, srv.Client())

	if _, err := f.GetUserEntitlements(context.Background(), "u-1"); err == nil {
		t.Fatal("expected error on malformed JSON")
	}
}

func TestUserEntitlementsFetcher_EmptyUserIDRejected(t *testing.T) {
	f := entitlementsservice.NewUserEntitlementsFetcher("http://unused", http.DefaultClient)
	if _, err := f.GetUserEntitlements(context.Background(), ""); err == nil {
		t.Fatal("expected error on empty userID")
	}
}
