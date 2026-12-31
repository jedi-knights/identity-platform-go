package http_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	authhttp "github.com/ocrosby/identity-platform-go/services/login-ui/internal/adapters/inbound/http"
	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/ports"
)

type fakeUsageReader struct {
	lastTenantID string
	summary      *ports.UsageSummary
	err          error
}

func (f *fakeUsageReader) FetchUsage(_ context.Context, tenantID string) (*ports.UsageSummary, error) {
	f.lastTenantID = tenantID
	if f.err != nil {
		return nil, f.err
	}
	return f.summary, nil
}

func sampleSummary() *ports.UsageSummary {
	return &ports.UsageSummary{
		TenantID:            "t-1",
		MonthlyChargesCents: 2599,
		Currency:            "USD",
		Subscriptions: []ports.UsageSubscription{
			{
				ExternalSubscriptionID: "sub-cutline",
				PlanCode:               "cutline-tier-2",
				AmountCents:            999,
				Currency:               "USD",
				Metrics: []ports.UsageMetric{
					{Code: "api.requests", DisplayName: "API Requests", UnitsCount: 1200, AmountCents: 999},
				},
			},
			{
				ExternalSubscriptionID: "sub-holocron",
				PlanCode:               "holocron-broker-starter",
				AmountCents:            1600,
				Currency:               "USD",
				Metrics: []ports.UsageMetric{
					{Code: "broker.publish.messages", DisplayName: "Messages published", UnitsCount: 50000, AmountCents: 1600},
				},
			},
		},
	}
}

func TestPortalDashboardGet_NoReaderReturns503(t *testing.T) {
	h := authhttp.NewHandler(nil, nil, noopLogger())

	req := httptest.NewRequest(http.MethodGet, "/dashboard?tenant=t-1", nil)
	rec := httptest.NewRecorder()
	h.PortalDashboardGet(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
}

func TestPortalDashboardGet_MissingTenantReturns400(t *testing.T) {
	h := authhttp.NewHandler(nil, nil, noopLogger()).WithUsageReader(&fakeUsageReader{})

	req := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	rec := httptest.NewRecorder()
	h.PortalDashboardGet(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestPortalDashboardGet_RendersUsageTotals(t *testing.T) {
	reader := &fakeUsageReader{summary: sampleSummary()}
	h := authhttp.NewHandler(nil, nil, noopLogger()).WithUsageReader(reader)

	req := httptest.NewRequest(http.MethodGet, "/dashboard?tenant=t-1", nil)
	rec := httptest.NewRecorder()
	h.PortalDashboardGet(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	if reader.lastTenantID != "t-1" {
		t.Errorf("tenant forwarded: want t-1, got %q", reader.lastTenantID)
	}
	body := rec.Body.String()
	assertContains(t, body, `data-testid="sub-sub-cutline"`)
	assertContains(t, body, `data-testid="sub-sub-holocron"`)
	assertContains(t, body, `data-testid="metric-api.requests"`)
	assertContains(t, body, `data-testid="metric-broker.publish.messages"`)
	// Headline total renders as a formatted USD amount.
	assertContains(t, body, `$25.99`)
	// Per-subscription totals render.
	assertContains(t, body, `$9.99`)
	assertContains(t, body, `$16.00`)
}

func TestPortalDashboardGet_RendersInsideSharedChrome(t *testing.T) {
	// Arrange
	h := authhttp.NewHandler(nil, nil, noopLogger()).
		WithUsageReader(&fakeUsageReader{summary: sampleSummary()})
	req := httptest.NewRequest(http.MethodGet, "/dashboard?tenant=t-1", nil)
	rec := httptest.NewRecorder()

	// Act
	h.PortalDashboardGet(rec, req)

	// Assert
	assertSharedChrome(t, rec.Body.String())
}

func TestPortalDashboardGet_EmptySummaryRendersEmptyState(t *testing.T) {
	reader := &fakeUsageReader{summary: &ports.UsageSummary{TenantID: "t-1"}}
	h := authhttp.NewHandler(nil, nil, noopLogger()).WithUsageReader(reader)

	req := httptest.NewRequest(http.MethodGet, "/dashboard?tenant=t-1", nil)
	rec := httptest.NewRecorder()
	h.PortalDashboardGet(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	assertContains(t, rec.Body.String(), `data-testid="dashboard-empty"`)
}

func TestPortalDashboardGet_ReaderErrorReturns500(t *testing.T) {
	reader := &fakeUsageReader{err: errors.New("lago down")}
	h := authhttp.NewHandler(nil, nil, noopLogger()).WithUsageReader(reader)

	req := httptest.NewRequest(http.MethodGet, "/dashboard?tenant=t-1", nil)
	rec := httptest.NewRecorder()
	h.PortalDashboardGet(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
}

func TestPortalDashboardGet_BillingWired_RendersManageBillingLink(t *testing.T) {
	reader := &fakeUsageReader{summary: sampleSummary()}
	billing := &fakeBilling{}
	h := authhttp.NewHandler(nil, nil, noopLogger()).
		WithUsageReader(reader).
		WithBilling(billing, "https://unused/success", "https://unused/cancel")

	req := httptest.NewRequest(http.MethodGet, "/dashboard?tenant=t+1", nil)
	rec := httptest.NewRecorder()
	h.PortalDashboardGet(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	assertContains(t, body, `data-testid="dashboard-manage-billing"`)
	// The tenant arrives as ?tenant=t+1 (decodes to "t 1"), is
	// re-escaped by net/url.QueryEscape to "t+1", and then html/
	// template's URL-attribute context HTML-entity-escapes the raw
	// `+` to `&#43;`. Browsers round-trip the entity back to `+`
	// before the request reaches PortalGet, so this preserves the
	// Lago subject identity through the redirect chain.
	assertContains(t, body, `href="/billing/portal?subject=t&#43;1"`)
}

func TestPortalDashboardGet_BillingNil_HidesManageBillingLink(t *testing.T) {
	reader := &fakeUsageReader{summary: sampleSummary()}
	h := authhttp.NewHandler(nil, nil, noopLogger()).WithUsageReader(reader)

	req := httptest.NewRequest(http.MethodGet, "/dashboard?tenant=t-1", nil)
	rec := httptest.NewRecorder()
	h.PortalDashboardGet(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if strings.Contains(body, `data-testid="dashboard-manage-billing"`) {
		t.Error("manage-billing link should be hidden when billing is unwired")
	}
	if strings.Contains(body, `/billing/portal`) {
		t.Error("billing portal URL should not appear when billing is unwired")
	}
}

func TestFormatCentsUSD(t *testing.T) {
	cases := []struct {
		cents int64
		want  string
	}{
		{0, "$0.00"},
		{1, "$0.01"},
		{99, "$0.99"},
		{100, "$1.00"},
		{2599, "$25.99"},
		{123456, "$1234.56"},
	}
	for _, tc := range cases {
		t.Run(strings.ReplaceAll(tc.want, " ", "_"), func(t *testing.T) {
			got := authhttp.FormatCentsUSD(tc.cents)
			if got != tc.want {
				t.Errorf("FormatCentsUSD(%d) = %q, want %q", tc.cents, got, tc.want)
			}
		})
	}
}
