package lago_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/adapters/outbound/lago"
	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/ports"
)

// serveLagoUsage returns an httptest server that mocks Lago's two
// endpoints the usage reader calls: /subscriptions (list) and
// /customers/{id}/current_usage (per-sub). The server routes by
// path prefix so one handler covers both calls.
func serveLagoUsage(t *testing.T, usageResponses map[string]string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/v1/subscriptions"):
			_, _ = fmt.Fprint(w, `{"subscriptions":[
				{"external_id":"sub-cutline","plan_code":"cutline-tier-2"},
				{"external_id":"sub-holocron","plan_code":"holocron-broker-pro"}
			]}`)
		case strings.HasPrefix(r.URL.Path, "/api/v1/customers/"):
			sub := r.URL.Query().Get("external_subscription_id")
			body, ok := usageResponses[sub]
			if !ok {
				http.Error(w, "unknown sub: "+sub, http.StatusNotFound)
				return
			}
			_, _ = fmt.Fprint(w, body)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestFetchUsage_AggregatesAcrossSubscriptions(t *testing.T) {
	srv := serveLagoUsage(t, map[string]string{
		"sub-cutline": `{"customer_usage":{
			"amount_cents":999,"currency":"USD",
			"charges_usage":[{"units":"1200","amount_cents":999,
				"billable_metric":{"code":"api.requests","name":"API Requests"}}]
		}}`,
		"sub-holocron": `{"customer_usage":{
			"amount_cents":1600,"currency":"USD",
			"charges_usage":[{"units":"50000","amount_cents":1600,
				"billable_metric":{"code":"broker.publish.messages","name":"Messages published"}}]
		}}`,
	})
	client := lago.New(srv.URL, "test-key", srv.Client())

	summary, err := client.FetchUsage(context.Background(), "t-1")
	if err != nil {
		t.Fatalf("FetchUsage: %v", err)
	}
	assertSummaryTotals(t, summary)
	assertFirstSubscription(t, summary)
}

// assertSummaryTotals verifies the top-level aggregate fields. Split
// from the main test so the main test stays under the gocyclo cap.
func assertSummaryTotals(t *testing.T, s *ports.UsageSummary) {
	t.Helper()
	if s.TenantID != "t-1" {
		t.Errorf("TenantID: got %q, want t-1", s.TenantID)
	}
	if s.MonthlyChargesCents != 2599 {
		t.Errorf("MonthlyCharges: got %d, want 2599", s.MonthlyChargesCents)
	}
	if s.Currency != "USD" {
		t.Errorf("Currency: got %q, want USD", s.Currency)
	}
	if len(s.Subscriptions) != 2 {
		t.Fatalf("Subscriptions: got %d, want 2", len(s.Subscriptions))
	}
}

// assertFirstSubscription pins the per-tile shape the dashboard
// renders — plan code threaded from list-subscriptions, metrics
// projected verbatim from charges_usage.
func assertFirstSubscription(t *testing.T, s *ports.UsageSummary) {
	t.Helper()
	if got := s.Subscriptions[0].PlanCode; got != "cutline-tier-2" {
		t.Errorf("sub[0].PlanCode: got %q, want cutline-tier-2", got)
	}
	if len(s.Subscriptions[0].Metrics) != 1 {
		t.Fatalf("sub[0].Metrics: got %d, want 1", len(s.Subscriptions[0].Metrics))
	}
	m := s.Subscriptions[0].Metrics[0]
	if m.Code != "api.requests" || m.UnitsCount != 1200 || m.AmountCents != 999 {
		t.Errorf("sub[0].Metrics[0]: got %+v", m)
	}
}

func TestFetchUsage_EmptySubscriptionsReturnsEmptySummary(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `{"subscriptions":[]}`)
	}))
	defer srv.Close()
	client := lago.New(srv.URL, "test-key", srv.Client())

	summary, err := client.FetchUsage(context.Background(), "t-empty")
	if err != nil {
		t.Fatalf("FetchUsage: %v", err)
	}
	if summary.MonthlyChargesCents != 0 {
		t.Errorf("MonthlyCharges: got %d, want 0", summary.MonthlyChargesCents)
	}
	if len(summary.Subscriptions) != 0 {
		t.Errorf("Subscriptions: got %d, want 0", len(summary.Subscriptions))
	}
}

func TestFetchUsage_EmptyTenantRejected(t *testing.T) {
	// No server needed — the empty-tenant guard runs before any
	// HTTP call.
	client := lago.New("http://unused", "test-key", http.DefaultClient)
	_, err := client.FetchUsage(context.Background(), "")
	if err == nil {
		t.Fatal("expected error for empty tenantID")
	}
}
