package http_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	authhttp "github.com/ocrosby/identity-platform-go/services/login-ui/internal/adapters/inbound/http"
)

func sampleCatalog() *authhttp.PortalCatalog {
	return &authhttp.PortalCatalog{
		Services: []authhttp.PortalCatalogService{
			{
				ServiceID:   "cutline",
				DisplayName: "Cutline Sports Data",
				Description: "Standings, scores, rosters.",
				Bundles: []authhttp.PortalBundle{
					{BundleID: "cutline-tier-2", Name: "Cutline Tier 2", Description: "Developer tier", DisplayPrice: "$29/mo"},
				},
			},
			{
				ServiceID:   "holocron",
				DisplayName: "Holocron Broker",
				Bundles: []authhttp.PortalBundle{
					{BundleID: "holocron-broker-starter", Name: "Starter", DisplayPrice: "$49/mo"},
					{BundleID: "holocron-broker-pro", Name: "Pro", DisplayPrice: "$199/mo"},
				},
			},
		},
	}
}

func TestPortalPlansGet_NoCatalogReturns503(t *testing.T) {
	h := authhttp.NewHandler(nil, nil, noopLogger())

	req := httptest.NewRequest(http.MethodGet, "/plans", nil)
	rec := httptest.NewRecorder()
	h.PortalPlansGet(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
}

func TestPortalPlansGet_RendersCatalogGroupedByService(t *testing.T) {
	h := authhttp.NewHandler(nil, nil, noopLogger()).WithPortalCatalog(sampleCatalog())

	req := httptest.NewRequest(http.MethodGet, "/plans?tenant=t-1&email=buyer@example.test&return_to=https://app.test/post", nil)
	rec := httptest.NewRecorder()
	h.PortalPlansGet(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200, body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	assertContains(t, body, `data-testid="service-cutline"`)
	assertContains(t, body, `data-testid="service-holocron"`)
	assertContains(t, body, `data-testid="bundle-cutline-tier-2"`)
	assertContains(t, body, `data-testid="bundle-holocron-broker-starter"`)
	assertContains(t, body, `data-testid="bundle-holocron-broker-pro"`)
	// Hidden identity fields carry GET → POST state.
	assertContains(t, body, `name="tenant_id" value="t-1"`)
	assertContains(t, body, `name="email" value="buyer@example.test"`)
	assertContains(t, body, `name="return_to" value="https://app.test/post"`)
	// The form posts to the portal-checkout route.
	assertContains(t, body, `action="/checkout"`)
}

func TestPortalPlansGet_RendersInsideSharedChrome(t *testing.T) {
	// Arrange
	h := authhttp.NewHandler(nil, nil, noopLogger()).WithPortalCatalog(sampleCatalog())
	req := httptest.NewRequest(http.MethodGet, "/plans", nil)
	rec := httptest.NewRecorder()

	// Act
	h.PortalPlansGet(rec, req)

	// Assert
	assertSharedChrome(t, rec.Body.String())
}

func TestPortalPlansGet_EmptyCatalogRendersEmptyState(t *testing.T) {
	h := authhttp.NewHandler(nil, nil, noopLogger()).WithPortalCatalog(&authhttp.PortalCatalog{})

	req := httptest.NewRequest(http.MethodGet, "/plans", nil)
	rec := httptest.NewRecorder()
	h.PortalPlansGet(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	assertContains(t, rec.Body.String(), `data-testid="portal-empty"`)
}

func TestPortalPlansGet_CheckboxesAreMultiSelect(t *testing.T) {
	// The whole point of this page is multi-select — the bundles
	// MUST render as checkbox inputs, not radios or buttons. A
	// regression here silently narrows the portal to single-pick.
	h := authhttp.NewHandler(nil, nil, noopLogger()).WithPortalCatalog(sampleCatalog())

	req := httptest.NewRequest(http.MethodGet, "/plans", nil)
	rec := httptest.NewRecorder()
	h.PortalPlansGet(rec, req)

	body := rec.Body.String()
	if !strings.Contains(body, `type="checkbox"`) {
		t.Fatal("portal-plans must render checkboxes")
	}
	// Three bundles in the sample catalog → three bundle_ids checkboxes.
	if n := strings.Count(body, `name="bundle_ids"`); n != 3 {
		t.Errorf(`bundle_ids inputs = %d, want 3`, n)
	}
}

func assertContains(t *testing.T, haystack, needle string) {
	t.Helper()
	if !strings.Contains(haystack, needle) {
		t.Errorf("response missing %q", needle)
	}
}
