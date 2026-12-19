package stripecheckout_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stripe/stripe-go/v83"

	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/adapters/outbound/stripecheckout"
	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/ports"
)

// baseSessionRequest returns a fully-populated OpenStripeSessionRequest
// so individual tests mutate one field without re-specifying the rest.
func baseSessionRequest() ports.OpenStripeSessionRequest {
	return ports.OpenStripeSessionRequest{
		TenantID: "7f3a8b00-0000-0000-0000-000000000001",
		Email:    "ops@acme.test",
		LineItems: []ports.StripeLineItem{
			{PriceID: "price_cutline_pro", Quantity: 1, BundleID: "cutline-tier-pro"},
			{PriceID: "price_holocron_pro", Quantity: 1, BundleID: "holocron-broker-pro"},
		},
		SuccessURL: "https://login.example/signup/success",
		CancelURL:  "https://login.example/signup/cancel",
	}
}

// capturedRequest records the one HTTP request the fake Stripe sees.
// Extracted so the wire-shape and idempotency tests each fan out
// focused assertions without stacking cyclomatic complexity.
type capturedRequest struct {
	Method         string
	Path           string
	Body           url.Values
	IdempotencyKey string
	Authorization  string
}

// fakeStripeServer returns an httptest.Server that emulates Stripe's
// Checkout Sessions API enough for these tests. The recorded request
// is populated on every call so tests can assert on it.
func fakeStripeServer(t *testing.T, rec *capturedRequest, respBody string, respStatus int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.Method = r.Method
		rec.Path = r.URL.Path
		rec.IdempotencyKey = r.Header.Get("Idempotency-Key")
		rec.Authorization = r.Header.Get("Authorization")
		raw, _ := io.ReadAll(r.Body)
		rec.Body, _ = url.ParseQuery(string(raw))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(respStatus)
		_, _ = w.Write([]byte(respBody))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// newOwner constructs a SubscriptionOwner wired to srv. Tests pass
// srv.URL via a custom BackendConfig so stripe-go issues its POST
// against the local fake instead of api.stripe.com.
func newOwner(_ *testing.T, srv *httptest.Server) *stripecheckout.SubscriptionOwner {
	backend := stripe.GetBackendWithConfig(stripe.APIBackend, &stripe.BackendConfig{
		URL:               stripe.String(srv.URL),
		HTTPClient:        srv.Client(),
		MaxNetworkRetries: stripe.Int64(0), // fail fast in tests
	})
	backends := &stripe.Backends{API: backend, Connect: backend, Uploads: backend}
	return stripecheckout.New("sk_test_fake", stripecheckout.WithBackends(backends))
}

// successBody is the trimmed JSON shape stripe-go deserializes a
// successful checkout.session.create response into. The full Stripe
// response is dozens of fields; only id + url are load-bearing on
// the adapter's return.
const successBody = `{
  "id": "cs_test_abc123",
  "object": "checkout.session",
  "url": "https://checkout.stripe.com/c/pay/cs_test_abc123",
  "mode": "subscription",
  "status": "open"
}`

func TestOpenSession_ReturnsSessionIDAndURL(t *testing.T) {
	// Arrange
	rec := &capturedRequest{}
	srv := fakeStripeServer(t, rec, successBody, http.StatusOK)
	owner := newOwner(t, srv)

	// Act
	session, err := owner.OpenSession(context.Background(), baseSessionRequest())

	// Assert
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	if session.ID != "cs_test_abc123" {
		t.Errorf("ID = %q, want cs_test_abc123", session.ID)
	}
	if session.URL != "https://checkout.stripe.com/c/pay/cs_test_abc123" {
		t.Errorf("URL = %q", session.URL)
	}
}

func TestOpenSession_PostsCorrectWireShape(t *testing.T) {
	// Arrange
	rec := &capturedRequest{}
	srv := fakeStripeServer(t, rec, successBody, http.StatusOK)
	owner := newOwner(t, srv)

	// Act
	_, err := owner.OpenSession(context.Background(), baseSessionRequest())
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}

	// Assert — HTTP-level invariants (method/path/auth/content-type)
	// are what every Stripe caller depends on.
	if rec.Method != http.MethodPost {
		t.Errorf("method = %q, want POST", rec.Method)
	}
	if rec.Path != "/v1/checkout/sessions" {
		t.Errorf("path = %q, want /v1/checkout/sessions", rec.Path)
	}
	if !strings.HasPrefix(rec.Authorization, "Bearer ") {
		t.Errorf("Authorization header missing Bearer: %q", rec.Authorization)
	}
}

func TestOpenSession_PostsSubscriptionModeAndClientReference(t *testing.T) {
	// Arrange
	rec := &capturedRequest{}
	srv := fakeStripeServer(t, rec, successBody, http.StatusOK)
	owner := newOwner(t, srv)

	// Act
	_, err := owner.OpenSession(context.Background(), baseSessionRequest())
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}

	// Assert — mode=subscription is load-bearing for Stripe to
	// create a Subscription rather than a one-time PaymentIntent.
	// client_reference_id carries tenant_id so the webhook can join
	// back to the pending record (ADR-0033 §3).
	if got := rec.Body.Get("mode"); got != "subscription" {
		t.Errorf("mode = %q, want subscription", got)
	}
	if got := rec.Body.Get("client_reference_id"); got != baseSessionRequest().TenantID {
		t.Errorf("client_reference_id = %q, want %q", got, baseSessionRequest().TenantID)
	}
	if got := rec.Body.Get("customer_email"); got != baseSessionRequest().Email {
		t.Errorf("customer_email = %q", got)
	}
	if got := rec.Body.Get("success_url"); got != baseSessionRequest().SuccessURL {
		t.Errorf("success_url = %q", got)
	}
	if got := rec.Body.Get("cancel_url"); got != baseSessionRequest().CancelURL {
		t.Errorf("cancel_url = %q", got)
	}
}

func TestOpenSession_PostsLineItemsAsBracketedParams(t *testing.T) {
	// Arrange
	rec := &capturedRequest{}
	srv := fakeStripeServer(t, rec, successBody, http.StatusOK)
	owner := newOwner(t, srv)

	// Act
	_, err := owner.OpenSession(context.Background(), baseSessionRequest())
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}

	// Assert — Stripe form encoding is line_items[N][price] and
	// line_items[N][quantity]. Load-bearing: wrong bracket shape
	// means Stripe rejects the request with 400 at prod.
	got0Price := rec.Body.Get("line_items[0][price]")
	got1Price := rec.Body.Get("line_items[1][price]")
	// Order isn't guaranteed by the Go map iteration in some stripe-go
	// versions, so assert on the set rather than positional slots.
	gotPrices := map[string]bool{got0Price: true, got1Price: true}
	wantPrices := map[string]bool{
		"price_cutline_pro":  true,
		"price_holocron_pro": true,
	}
	for k := range wantPrices {
		if !gotPrices[k] {
			t.Errorf("line_items missing price %q (got %v)", k, gotPrices)
		}
	}
	if got := rec.Body.Get("line_items[0][quantity]"); got != "1" {
		t.Errorf("line_items[0][quantity] = %q, want 1", got)
	}
}

func TestOpenSession_IdempotencyKeyIsDeterministic(t *testing.T) {
	// Arrange
	rec1, rec2 := &capturedRequest{}, &capturedRequest{}
	srv1 := fakeStripeServer(t, rec1, successBody, http.StatusOK)
	srv2 := fakeStripeServer(t, rec2, successBody, http.StatusOK)

	// Act — two separate owners, same inputs, same key.
	if _, err := newOwner(t, srv1).OpenSession(context.Background(), baseSessionRequest()); err != nil {
		t.Fatalf("first: %v", err)
	}
	if _, err := newOwner(t, srv2).OpenSession(context.Background(), baseSessionRequest()); err != nil {
		t.Fatalf("second: %v", err)
	}

	// Assert
	if rec1.IdempotencyKey == "" {
		t.Fatal("no Idempotency-Key header sent")
	}
	if !strings.HasPrefix(rec1.IdempotencyKey, "portal-") {
		t.Errorf("Idempotency-Key = %q, want portal-* prefix", rec1.IdempotencyKey)
	}
	if rec1.IdempotencyKey != rec2.IdempotencyKey {
		t.Errorf("identical inputs produced different keys: %q vs %q",
			rec1.IdempotencyKey, rec2.IdempotencyKey)
	}
}

func TestOpenSession_IdempotencyKeyDiffersOnDifferentInputs(t *testing.T) {
	// Arrange — change the bundle set; key MUST differ so Stripe
	// opens a new session rather than reusing the first.
	rec1, rec2 := &capturedRequest{}, &capturedRequest{}
	srv1 := fakeStripeServer(t, rec1, successBody, http.StatusOK)
	srv2 := fakeStripeServer(t, rec2, successBody, http.StatusOK)

	req1 := baseSessionRequest()
	req2 := baseSessionRequest()
	req2.LineItems = req2.LineItems[:1] // drop holocron

	// Act
	if _, err := newOwner(t, srv1).OpenSession(context.Background(), req1); err != nil {
		t.Fatalf("req1: %v", err)
	}
	if _, err := newOwner(t, srv2).OpenSession(context.Background(), req2); err != nil {
		t.Fatalf("req2: %v", err)
	}

	// Assert
	if rec1.IdempotencyKey == rec2.IdempotencyKey {
		t.Errorf("different bundle sets produced same key: %q", rec1.IdempotencyKey)
	}
}

func TestOpenSession_IdempotencyKeyIgnoresBundleOrder(t *testing.T) {
	// Arrange — same bundles in opposite order MUST produce the
	// same key; otherwise a UI reordering would silently open a
	// second session.
	rec1, rec2 := &capturedRequest{}, &capturedRequest{}
	srv1 := fakeStripeServer(t, rec1, successBody, http.StatusOK)
	srv2 := fakeStripeServer(t, rec2, successBody, http.StatusOK)

	req1 := baseSessionRequest()
	req2 := baseSessionRequest()
	req2.LineItems = []ports.StripeLineItem{req1.LineItems[1], req1.LineItems[0]}

	// Act
	if _, err := newOwner(t, srv1).OpenSession(context.Background(), req1); err != nil {
		t.Fatalf("req1: %v", err)
	}
	if _, err := newOwner(t, srv2).OpenSession(context.Background(), req2); err != nil {
		t.Fatalf("req2: %v", err)
	}

	// Assert
	if rec1.IdempotencyKey != rec2.IdempotencyKey {
		t.Errorf("bundle-order permutation produced different keys: %q vs %q",
			rec1.IdempotencyKey, rec2.IdempotencyKey)
	}
}

func TestOpenSession_SurfacesStripeAPIError(t *testing.T) {
	// Arrange — Stripe rejects with 400 for an invalid request. The
	// adapter must surface the error rather than silently returning
	// an empty session.
	errBody := `{"error":{"type":"invalid_request_error","message":"No such price: price_invalid"}}`
	srv := fakeStripeServer(t, &capturedRequest{}, errBody, http.StatusBadRequest)
	owner := newOwner(t, srv)

	// Act
	_, err := owner.OpenSession(context.Background(), baseSessionRequest())

	// Assert
	if err == nil {
		t.Fatal("expected error on 400, got nil")
	}
}

func TestOpenSession_ValidationCases(t *testing.T) {
	// Arrange — every required field in a sub-test matrix. All must
	// short-circuit before the HTTP call.
	hits := atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	owner := newOwner(t, srv)

	for _, tc := range []struct {
		name   string
		mutate func(*ports.OpenStripeSessionRequest)
	}{
		{"empty tenant_id", func(r *ports.OpenStripeSessionRequest) { r.TenantID = "" }},
		{"empty email", func(r *ports.OpenStripeSessionRequest) { r.Email = "" }},
		{"empty line_items", func(r *ports.OpenStripeSessionRequest) { r.LineItems = nil }},
		{"empty price_id", func(r *ports.OpenStripeSessionRequest) { r.LineItems[0].PriceID = "" }},
		{"zero quantity", func(r *ports.OpenStripeSessionRequest) { r.LineItems[0].Quantity = 0 }},
		{"empty success_url", func(r *ports.OpenStripeSessionRequest) { r.SuccessURL = "" }},
		{"empty cancel_url", func(r *ports.OpenStripeSessionRequest) { r.CancelURL = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := hits.Load()
			req := baseSessionRequest()
			tc.mutate(&req)
			_, err := owner.OpenSession(context.Background(), req)
			if err == nil {
				t.Errorf("expected error for %s", tc.name)
			}
			if hits.Load() != before {
				t.Errorf("Stripe called despite validation failure for %s", tc.name)
			}
		})
	}
}

func TestNew_PanicsOnEmptySecretKey(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Error("expected panic on empty secret key")
		}
	}()
	_ = stripecheckout.New("")
}

// Keep the json import honest when a future test parses the body.
var _ = json.Unmarshal
