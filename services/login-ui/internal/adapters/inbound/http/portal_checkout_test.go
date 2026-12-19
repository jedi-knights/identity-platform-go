package http_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/jedi-knights/go-logging/pkg/logging"

	authhttp "github.com/ocrosby/identity-platform-go/services/login-ui/internal/adapters/inbound/http"
	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/usecase/checkout"
)

func noopLogger() logging.Logger {
	return logging.New(logging.Config{Output: io.Discard})
}

// fakePortalOpener records the last OpenCheckout call and returns a
// pre-set result or error. Zero value is the "stripe is down" shape —
// every call returns errFakeFailure.
type fakePortalOpener struct {
	resp    *checkout.OpenCheckoutResult
	err     error
	lastReq checkout.OpenCheckoutRequest
	calls   int
}

func (f *fakePortalOpener) OpenCheckout(_ context.Context, req checkout.OpenCheckoutRequest) (*checkout.OpenCheckoutResult, error) {
	f.calls++
	f.lastReq = req
	if f.err != nil {
		return nil, f.err
	}
	return f.resp, nil
}

func TestPortalCheckoutPost_RedirectsToStripe(t *testing.T) {
	opener := &fakePortalOpener{resp: &checkout.OpenCheckoutResult{
		StripeSessionID: "cs_test_abc",
		URL:             "https://checkout.stripe.com/pay/cs_test_abc",
	}}
	h := authhttp.NewHandler(nil, nil, noopLogger()).
		WithBilling(nil, "https://example.test/success", "https://example.test/cancel").
		WithPortalAggregator(opener)

	form := url.Values{}
	form.Set("tenant_id", "tenant-123")
	form.Set("email", "buyer@example.test")
	form.Add("bundle_ids", "cutline-tier-2")
	form.Add("bundle_ids", "holocron-starter")

	req := httptest.NewRequest(http.MethodPost, "/portal/checkout", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()

	h.PortalCheckoutPost(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status: want 302, got %d body=%s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Location"); got != "https://checkout.stripe.com/pay/cs_test_abc" {
		t.Fatalf("location: want stripe URL, got %q", got)
	}
	if opener.calls != 1 {
		t.Fatalf("opener calls: want 1, got %d", opener.calls)
	}
	got := opener.lastReq
	assertPortalCheckoutRequest(t, got, "tenant-123", "buyer@example.test",
		[]string{"cutline-tier-2", "holocron-starter"},
		"https://example.test/success", "https://example.test/cancel")
}

func TestPortalCheckoutPost_CommaSeparatedBundleIDs(t *testing.T) {
	opener := &fakePortalOpener{resp: &checkout.OpenCheckoutResult{
		StripeSessionID: "cs_test_abc",
		URL:             "https://checkout.stripe.com/pay/cs_test_abc",
	}}
	h := authhttp.NewHandler(nil, nil, noopLogger()).
		WithBilling(nil, "https://example.test/s", "https://example.test/c").
		WithPortalAggregator(opener)

	form := url.Values{}
	form.Set("tenant_id", "tenant-1")
	form.Set("email", "buyer@example.test")
	form.Set("bundle_ids", "cutline-tier-2, holocron-starter ,mcp-nwsl-t1")

	req := httptest.NewRequest(http.MethodPost, "/portal/checkout", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()

	h.PortalCheckoutPost(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status: want 302, got %d", rec.Code)
	}
	got := opener.lastReq.BundleIDs
	want := []string{"cutline-tier-2", "holocron-starter", "mcp-nwsl-t1"}
	if !equalStrings(got, want) {
		t.Fatalf("bundle_ids: want %v, got %v", want, got)
	}
}

func TestPortalCheckoutPost_OverrideURLs(t *testing.T) {
	opener := &fakePortalOpener{resp: &checkout.OpenCheckoutResult{
		StripeSessionID: "cs_test_abc",
		URL:             "https://checkout.stripe.com/pay/cs_test_abc",
	}}
	h := authhttp.NewHandler(nil, nil, noopLogger()).
		WithBilling(nil, "https://default.test/s", "https://default.test/c").
		WithPortalAggregator(opener)

	form := url.Values{}
	form.Set("tenant_id", "tenant-1")
	form.Set("email", "buyer@example.test")
	form.Add("bundle_ids", "cutline-tier-2")
	form.Set("success_url", "https://override.test/s")
	form.Set("cancel_url", "https://override.test/c")

	req := httptest.NewRequest(http.MethodPost, "/portal/checkout", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()

	h.PortalCheckoutPost(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status: want 302, got %d", rec.Code)
	}
	if got := opener.lastReq.SuccessURL; got != "https://override.test/s" {
		t.Fatalf("SuccessURL: want override, got %q", got)
	}
	if got := opener.lastReq.CancelURL; got != "https://override.test/c" {
		t.Fatalf("CancelURL: want override, got %q", got)
	}
}

func TestPortalCheckoutPost_NotWiredReturns503(t *testing.T) {
	h := authhttp.NewHandler(nil, nil, noopLogger())

	req := httptest.NewRequest(http.MethodPost, "/portal/checkout", strings.NewReader(""))
	rec := httptest.NewRecorder()

	h.PortalCheckoutPost(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status: want 503, got %d", rec.Code)
	}
}

func TestPortalCheckoutPost_MissingFieldsReturn400(t *testing.T) {
	cases := []struct {
		name string
		form url.Values
	}{
		{
			name: "missing tenant_id",
			form: url.Values{
				"email":      []string{"buyer@example.test"},
				"bundle_ids": []string{"cutline-tier-2"},
			},
		},
		{
			name: "missing email",
			form: url.Values{
				"tenant_id":  []string{"tenant-1"},
				"bundle_ids": []string{"cutline-tier-2"},
			},
		},
		{
			name: "missing bundle_ids",
			form: url.Values{
				"tenant_id": []string{"tenant-1"},
				"email":     []string{"buyer@example.test"},
			},
		},
		{
			name: "empty bundle_ids after trim",
			form: url.Values{
				"tenant_id":  []string{"tenant-1"},
				"email":      []string{"buyer@example.test"},
				"bundle_ids": []string{" , ,"},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opener := &fakePortalOpener{}
			h := authhttp.NewHandler(nil, nil, noopLogger()).
				WithBilling(nil, "https://example.test/s", "https://example.test/c").
				WithPortalAggregator(opener)

			req := httptest.NewRequest(http.MethodPost, "/portal/checkout", strings.NewReader(tc.form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rec := httptest.NewRecorder()

			h.PortalCheckoutPost(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status: want 400, got %d body=%s", rec.Code, rec.Body.String())
			}
			if opener.calls != 0 {
				t.Fatalf("opener: want no call on 400, got %d", opener.calls)
			}
		})
	}
}

func TestPortalCheckoutPost_MissingURLsReturn400(t *testing.T) {
	// When the handler was constructed without WithBilling and the
	// client did not supply URL overrides, the URL fields are empty
	// and the handler must refuse rather than hand Stripe a blank
	// success URL.
	opener := &fakePortalOpener{}
	h := authhttp.NewHandler(nil, nil, noopLogger()).
		WithPortalAggregator(opener)

	form := url.Values{}
	form.Set("tenant_id", "tenant-1")
	form.Set("email", "buyer@example.test")
	form.Add("bundle_ids", "cutline-tier-2")

	req := httptest.NewRequest(http.MethodPost, "/portal/checkout", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()

	h.PortalCheckoutPost(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status: want 400, got %d", rec.Code)
	}
	if opener.calls != 0 {
		t.Fatalf("opener must not be called on validation failure, got %d calls", opener.calls)
	}
}

func TestPortalCheckoutPost_AggregatorErrorReturns500(t *testing.T) {
	opener := &fakePortalOpener{err: errors.New("stripe: service unavailable")}
	h := authhttp.NewHandler(nil, nil, noopLogger()).
		WithBilling(nil, "https://example.test/s", "https://example.test/c").
		WithPortalAggregator(opener)

	form := url.Values{}
	form.Set("tenant_id", "tenant-1")
	form.Set("email", "buyer@example.test")
	form.Add("bundle_ids", "cutline-tier-2")

	req := httptest.NewRequest(http.MethodPost, "/portal/checkout", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()

	h.PortalCheckoutPost(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status: want 500, got %d", rec.Code)
	}
	if opener.calls != 1 {
		t.Fatalf("opener calls: want 1, got %d", opener.calls)
	}
}

// assertPortalCheckoutRequest centralises the OpenCheckoutRequest
// field-by-field comparison so each test stays small (gocyclo cap).
func assertPortalCheckoutRequest(
	t *testing.T,
	got checkout.OpenCheckoutRequest,
	wantTenantID, wantEmail string,
	wantBundles []string,
	wantSuccess, wantCancel string,
) {
	t.Helper()
	if got.TenantID != wantTenantID {
		t.Errorf("TenantID: want %q, got %q", wantTenantID, got.TenantID)
	}
	if got.Email != wantEmail {
		t.Errorf("Email: want %q, got %q", wantEmail, got.Email)
	}
	if !equalStrings(got.BundleIDs, wantBundles) {
		t.Errorf("BundleIDs: want %v, got %v", wantBundles, got.BundleIDs)
	}
	if got.SuccessURL != wantSuccess {
		t.Errorf("SuccessURL: want %q, got %q", wantSuccess, got.SuccessURL)
	}
	if got.CancelURL != wantCancel {
		t.Errorf("CancelURL: want %q, got %q", wantCancel, got.CancelURL)
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
