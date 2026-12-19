package stripewebhook_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	stdhttp "net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jedi-knights/go-logging/pkg/logging"

	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/adapters/inbound/stripewebhook"
	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/usecase/checkout"
)

// ---- test doubles --------------------------------------------------

type fakeCompleter struct {
	calls    atomic.Int32
	lastID   string
	lastSub  string
	lastArgs checkout.CheckoutCompletedEvent
	result   *checkout.AggregateResult
	err      error
}

func (f *fakeCompleter) OnCheckoutCompleted(_ context.Context, event checkout.CheckoutCompletedEvent) (*checkout.AggregateResult, error) {
	f.calls.Add(1)
	f.lastID = event.StripeSessionID
	f.lastSub = event.StripeSubscriptionID
	f.lastArgs = event
	if f.err != nil {
		return nil, f.err
	}
	if f.result != nil {
		return f.result, nil
	}
	return &checkout.AggregateResult{
		TenantID:        "t-1",
		StripeSessionID: event.StripeSessionID,
		Results:         map[string]checkout.Result{},
	}, nil
}

// fakeLifecycle stubs the aggregator's lifecycle entry point.
// Captures the last event + returns a pre-set result (or zero
// value). Default-constructed is "accepts everything, returns an
// empty success" — good enough for tests that only need to assert
// the dispatch path.
type fakeLifecycle struct {
	calls    atomic.Int32
	lastArgs checkout.LifecycleEvent
	result   *checkout.LifecycleResult
	err      error
}

func (f *fakeLifecycle) OnSubscriptionLifecycle(_ context.Context, event checkout.LifecycleEvent) (*checkout.LifecycleResult, error) {
	f.calls.Add(1)
	f.lastArgs = event
	if f.err != nil {
		return nil, f.err
	}
	if f.result != nil {
		return f.result, nil
	}
	return &checkout.LifecycleResult{
		TenantID:             "t-1",
		StripeSubscriptionID: event.StripeSubscriptionID,
		StripeEventID:        event.StripeEventID,
		Results:              map[string]checkout.LifecycleBundleResult{},
	}, nil
}

// ---- helpers ------------------------------------------------------

const testSecret = "whsec_test_fake"

// signPayload builds a valid Stripe-Signature header for payload at
// the given timestamp. Mirrors Stripe's documented v1 signature
// scheme (HMAC-SHA256 over "timestamp.payload") so a test can
// synthesise a header stripe-go accepts.
func signPayload(t *testing.T, payload []byte, ts time.Time, secret string) string {
	t.Helper()
	signedPayload := fmt.Sprintf("%d.%s", ts.Unix(), payload)
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(signedPayload))
	sig := hex.EncodeToString(mac.Sum(nil))
	return fmt.Sprintf("t=%d,v1=%s", ts.Unix(), sig)
}

// sessionEventPayload returns the minimal JSON envelope stripe-go
// deserialises into a checkout.session.completed event. The
// top-level "object":"event" field is required — stripe-go's
// checkEventNotification refuses to parse anything else (it routes
// non-event envelopes to ParseEventNotification). Real Stripe
// webhook deliveries always carry this field.
func sessionEventPayload(id, sessionID string) []byte {
	return []byte(`{
		"id":"` + id + `",
		"object":"event",
		"type":"checkout.session.completed",
		"data":{"object":{"id":"` + sessionID + `","object":"checkout.session"}}
	}`)
}

func newServer(t *testing.T, completer *fakeCompleter, opts ...stripewebhook.Option) *httptest.Server {
	t.Helper()
	handler := stripewebhook.New(stripewebhook.Config{
		SigningSecret: testSecret,
		Completer:     completer,
		Lifecycle:     &fakeLifecycle{},
		Logger:        testLogger(),
	}, opts...)
	return httptest.NewServer(handler)
}

// newServerWithLifecycle lets a test observe the aggregator's
// lifecycle entry point directly. Shares the signing secret + logger
// with newServer so test fixtures stay interchangeable.
func newServerWithLifecycle(t *testing.T, completer *fakeCompleter, lifecycle *fakeLifecycle, opts ...stripewebhook.Option) *httptest.Server {
	t.Helper()
	handler := stripewebhook.New(stripewebhook.Config{
		SigningSecret: testSecret,
		Completer:     completer,
		Lifecycle:     lifecycle,
		Logger:        testLogger(),
	}, opts...)
	return httptest.NewServer(handler)
}

func testLogger() logging.Logger {
	return logging.New(logging.Config{Output: io.Discard})
}

func postSigned(t *testing.T, url string, payload []byte, sig string) *stdhttp.Response {
	t.Helper()
	req, err := stdhttp.NewRequest(stdhttp.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if sig != "" {
		req.Header.Set(stripewebhook.SignatureHeader, sig)
	}
	resp, err := stdhttp.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	return resp
}

// ---- tests --------------------------------------------------------

func TestServeHTTP_CheckoutCompletedDrivesCompleter(t *testing.T) {
	// Arrange
	completer := &fakeCompleter{}
	srv := newServer(t, completer)
	defer srv.Close()
	payload := sessionEventPayload("evt_1", "cs_test_abc")
	sig := signPayload(t, payload, time.Now(), testSecret)

	// Act
	resp := postSigned(t, srv.URL, payload, sig)
	defer func() { _ = resp.Body.Close() }()

	// Assert
	if resp.StatusCode != stdhttp.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want 200; body: %s", resp.StatusCode, body)
	}
	if completer.calls.Load() != 1 {
		t.Errorf("completer calls = %d, want 1", completer.calls.Load())
	}
	if completer.lastID != "cs_test_abc" {
		t.Errorf("session_id passed to completer = %q, want cs_test_abc", completer.lastID)
	}
}

func TestServeHTTP_RejectsMissingSignature(t *testing.T) {
	// Arrange
	completer := &fakeCompleter{}
	srv := newServer(t, completer)
	defer srv.Close()
	payload := sessionEventPayload("evt_1", "cs_test_abc")

	// Act — no Stripe-Signature header.
	resp := postSigned(t, srv.URL, payload, "")
	defer func() { _ = resp.Body.Close() }()

	// Assert
	if resp.StatusCode != stdhttp.StatusBadRequest {
		t.Errorf("status = %d, want 400", resp.StatusCode)
	}
	if completer.calls.Load() != 0 {
		t.Error("completer called despite missing signature")
	}
}

func TestServeHTTP_RejectsBadSignature(t *testing.T) {
	// Arrange
	completer := &fakeCompleter{}
	srv := newServer(t, completer)
	defer srv.Close()
	payload := sessionEventPayload("evt_1", "cs_test_abc")
	// Signed with the wrong secret.
	sig := signPayload(t, payload, time.Now(), "whsec_WRONG")

	// Act
	resp := postSigned(t, srv.URL, payload, sig)
	defer func() { _ = resp.Body.Close() }()

	// Assert
	if resp.StatusCode != stdhttp.StatusBadRequest {
		t.Errorf("status = %d, want 400", resp.StatusCode)
	}
	if completer.calls.Load() != 0 {
		t.Error("completer called despite bad signature")
	}
}

func TestServeHTTP_RejectsStaleTimestamp(t *testing.T) {
	// Arrange — timestamp outside the tolerance window.
	completer := &fakeCompleter{}
	srv := newServer(t, completer, stripewebhook.WithTolerance(1*time.Second))
	defer srv.Close()
	payload := sessionEventPayload("evt_1", "cs_test_abc")
	sig := signPayload(t, payload, time.Now().Add(-1*time.Hour), testSecret)

	// Act
	resp := postSigned(t, srv.URL, payload, sig)
	defer func() { _ = resp.Body.Close() }()

	// Assert — stripe-go rejects on tolerance; we surface as 400.
	if resp.StatusCode != stdhttp.StatusBadRequest {
		t.Errorf("status = %d, want 400", resp.StatusCode)
	}
}

func TestServeHTTP_IgnoresUnrelatedEventWith200(t *testing.T) {
	// Arrange — a type we're not routing on.
	completer := &fakeCompleter{}
	srv := newServer(t, completer)
	defer srv.Close()
	payload := []byte(`{
		"id":"evt_x",
		"object":"event",
		"type":"ping",
		"data":{"object":{"id":"whatever"}}
	}`)
	sig := signPayload(t, payload, time.Now(), testSecret)

	// Act
	resp := postSigned(t, srv.URL, payload, sig)
	defer func() { _ = resp.Body.Close() }()

	// Assert — 200 so Stripe does not retry.
	if resp.StatusCode != stdhttp.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want 200; body: %s", resp.StatusCode, body)
	}
	if completer.calls.Load() != 0 {
		t.Error("completer called for unrelated event type")
	}
}

func TestServeHTTP_LifecycleEventsAcknowledgedWith200(t *testing.T) {
	// Arrange — invoice/subscription events are deferred (follow-up
	// PR forwards them); must still return 200 so Stripe does not
	// retry.
	completer := &fakeCompleter{}
	srv := newServer(t, completer)
	defer srv.Close()
	for _, typ := range []string{
		"invoice.paid",
		"invoice.payment_failed",
		"customer.subscription.updated",
		"customer.subscription.deleted",
	} {
		t.Run(typ, func(t *testing.T) {
			payload := []byte(`{
				"id":"evt_y","object":"event","type":"` + typ + `",
				"data":{"object":{"id":"sub_xxx"}}
			}`)
			sig := signPayload(t, payload, time.Now(), testSecret)
			resp := postSigned(t, srv.URL, payload, sig)
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != stdhttp.StatusOK {
				t.Errorf("status for %s = %d, want 200", typ, resp.StatusCode)
			}
		})
	}
}

func TestServeHTTP_AggregatorErrorSurfacesAs500(t *testing.T) {
	// Arrange — the aggregator returns an error (unknown session,
	// infrastructure failure). 500 asks Stripe to retry.
	completer := &fakeCompleter{err: fmt.Errorf("session not found")}
	srv := newServer(t, completer)
	defer srv.Close()
	payload := sessionEventPayload("evt_1", "cs_test_abc")
	sig := signPayload(t, payload, time.Now(), testSecret)

	// Act
	resp := postSigned(t, srv.URL, payload, sig)
	defer func() { _ = resp.Body.Close() }()

	// Assert
	if resp.StatusCode != stdhttp.StatusInternalServerError {
		t.Errorf("status = %d, want 500", resp.StatusCode)
	}
}

func TestServeHTTP_PartialFailureStillReturns200(t *testing.T) {
	// Arrange — some bundles failed, aggregator returned HasFailures=
	// true but no top-level error. The handler returns 200 because
	// Stripe retrying the WHOLE webhook would re-fire the already-
	// succeeded fan-outs (idempotent, so safe, but not what we want
	// — the operator attends to the stuck bundle via logs).
	completer := &fakeCompleter{
		result: &checkout.AggregateResult{
			TenantID:        "t-1",
			StripeSessionID: "cs_test_abc",
			HasFailures:     true,
			Results: map[string]checkout.Result{
				"cutline-tier-pro":    {Response: nil, Err: fmt.Errorf("transient")},
				"holocron-broker-pro": {Response: nil},
			},
		},
	}
	srv := newServer(t, completer)
	defer srv.Close()
	payload := sessionEventPayload("evt_1", "cs_test_abc")
	sig := signPayload(t, payload, time.Now(), testSecret)

	// Act
	resp := postSigned(t, srv.URL, payload, sig)
	defer func() { _ = resp.Body.Close() }()

	// Assert
	if resp.StatusCode != stdhttp.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Errorf("status = %d, want 200 on partial failure; body: %s", resp.StatusCode, body)
	}
}

func TestServeHTTP_MissingSessionIDIs400(t *testing.T) {
	// Arrange — checkout.session.completed payload with no session
	// id. The handler should refuse rather than call the aggregator
	// with an empty id.
	completer := &fakeCompleter{}
	srv := newServer(t, completer)
	defer srv.Close()
	payload := []byte(`{
		"id":"evt_1","object":"event","type":"checkout.session.completed",
		"data":{"object":{"object":"checkout.session"}}
	}`)
	sig := signPayload(t, payload, time.Now(), testSecret)

	// Act
	resp := postSigned(t, srv.URL, payload, sig)
	defer func() { _ = resp.Body.Close() }()

	// Assert
	if resp.StatusCode != stdhttp.StatusBadRequest {
		t.Errorf("status = %d, want 400 on missing session id", resp.StatusCode)
	}
	if completer.calls.Load() != 0 {
		t.Error("completer called despite missing session id")
	}
}

func TestServeHTTP_BodyCapRejectsOversizedPayload(t *testing.T) {
	// Arrange — 2 KiB cap.
	completer := &fakeCompleter{}
	srv := newServer(t, completer, stripewebhook.WithMaxBodyBytes(2*1024))
	defer srv.Close()
	payload := []byte(`{"id":"evt_1","object":"event","type":"ping","data":{"object":{"junk":"` + strings.Repeat("x", 4*1024) + `"}}}`)
	sig := signPayload(t, payload, time.Now(), testSecret)

	// Act
	resp := postSigned(t, srv.URL, payload, sig)
	defer func() { _ = resp.Body.Close() }()

	// Assert
	if resp.StatusCode != stdhttp.StatusBadRequest {
		t.Errorf("status = %d, want 400 on oversized body", resp.StatusCode)
	}
}

func TestNew_PanicsOnMissingDependency(t *testing.T) {
	validCfg := func() stripewebhook.Config {
		return stripewebhook.Config{
			SigningSecret: testSecret,
			Completer:     &fakeCompleter{},
			Lifecycle:     &fakeLifecycle{},
			Logger:        testLogger(),
		}
	}
	for _, tc := range []struct {
		name   string
		mutate func(*stripewebhook.Config)
	}{
		{"empty SigningSecret", func(c *stripewebhook.Config) { c.SigningSecret = "" }},
		{"nil Completer", func(c *stripewebhook.Config) { c.Completer = nil }},
		{"nil Lifecycle", func(c *stripewebhook.Config) { c.Lifecycle = nil }},
		{"nil Logger", func(c *stripewebhook.Config) { c.Logger = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validCfg()
			tc.mutate(&cfg)
			defer func() {
				if r := recover(); r == nil {
					t.Errorf("expected panic for %s", tc.name)
				}
			}()
			_ = stripewebhook.New(cfg)
		})
	}
}

// invoicePaidEventPayload returns a minimal invoice.paid event
// payload. Stripe's shape for invoice.* carries object.id as the
// invoice id and object.subscription as the subscription id.
func invoicePaidEventPayload(eventID, invoiceID, subID, status string) []byte {
	return []byte(`{
		"id":"` + eventID + `",
		"object":"event",
		"type":"invoice.paid",
		"data":{"object":{"id":"` + invoiceID + `","object":"invoice","subscription":"` + subID + `","status":"` + status + `"}}
	}`)
}

// subscriptionUpdatedEventPayload returns a minimal
// customer.subscription.updated event payload. Stripe's shape for
// customer.subscription.* carries object.id as the subscription id
// directly.
func subscriptionUpdatedEventPayload(eventID, subID, status string) []byte {
	return []byte(`{
		"id":"` + eventID + `",
		"object":"event",
		"type":"customer.subscription.updated",
		"data":{"object":{"id":"` + subID + `","object":"subscription","status":"` + status + `"}}
	}`)
}

func TestServeHTTP_InvoicePaidRoutesToLifecycle(t *testing.T) {
	completer := &fakeCompleter{}
	lifecycle := &fakeLifecycle{}
	srv := newServerWithLifecycle(t, completer, lifecycle)
	defer srv.Close()

	payload := invoicePaidEventPayload("evt_1", "in_1", "sub_1", "paid")
	sig := signPayload(t, payload, time.Now(), testSecret)
	resp := postSigned(t, srv.URL, payload, sig)
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != stdhttp.StatusOK {
		t.Fatalf("status = %d, want 200 on routed lifecycle", resp.StatusCode)
	}
	if lifecycle.calls.Load() != 1 {
		t.Fatalf("lifecycle calls = %d, want 1", lifecycle.calls.Load())
	}
	assertLifecycleArgs(t, lifecycle.lastArgs, "invoice.paid", "sub_1", "in_1", "paid")
	if completer.calls.Load() != 0 {
		t.Error("completer was called on a lifecycle event")
	}
}

// assertLifecycleArgs centralises the field-by-field comparison so
// each lifecycle-routing test stays under the gocyclo cap.
func assertLifecycleArgs(t *testing.T, got checkout.LifecycleEvent, wantType, wantSub, wantInvoice, wantStatus string) {
	t.Helper()
	if got.StripeEventType != wantType {
		t.Errorf("event_type: want %q, got %q", wantType, got.StripeEventType)
	}
	if got.StripeSubscriptionID != wantSub {
		t.Errorf("subscription_id: want %q, got %q", wantSub, got.StripeSubscriptionID)
	}
	if got.StripeInvoiceID != wantInvoice {
		t.Errorf("invoice_id: want %q, got %q", wantInvoice, got.StripeInvoiceID)
	}
	if got.SubscriptionStatus != wantStatus {
		t.Errorf("status: want %q, got %q", wantStatus, got.SubscriptionStatus)
	}
}

func TestServeHTTP_SubscriptionUpdatedRoutesToLifecycle(t *testing.T) {
	completer := &fakeCompleter{}
	lifecycle := &fakeLifecycle{}
	srv := newServerWithLifecycle(t, completer, lifecycle)
	defer srv.Close()

	payload := subscriptionUpdatedEventPayload("evt_2", "sub_2", "past_due")
	sig := signPayload(t, payload, time.Now(), testSecret)
	resp := postSigned(t, srv.URL, payload, sig)
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != stdhttp.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if lifecycle.calls.Load() != 1 {
		t.Fatalf("lifecycle calls = %d, want 1", lifecycle.calls.Load())
	}
	assertLifecycleArgs(t, lifecycle.lastArgs, "customer.subscription.updated", "sub_2", "", "past_due")
}

func TestServeHTTP_LifecycleWithUnknownSubscriptionReturns200(t *testing.T) {
	// Aggregator returns ErrSubscriptionNotFound; webhook logs it
	// but still 200s so Stripe stops retrying.
	completer := &fakeCompleter{}
	lifecycle := &fakeLifecycle{err: checkout.ErrSubscriptionNotFound}
	srv := newServerWithLifecycle(t, completer, lifecycle)
	defer srv.Close()

	payload := subscriptionUpdatedEventPayload("evt_3", "sub_unknown", "canceled")
	sig := signPayload(t, payload, time.Now(), testSecret)
	resp := postSigned(t, srv.URL, payload, sig)
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != stdhttp.StatusOK {
		t.Fatalf("status = %d, want 200 even on unknown subscription", resp.StatusCode)
	}
}

func TestExtractCheckoutCompleted_CarriesSubscriptionID(t *testing.T) {
	completer := &fakeCompleter{}
	srv := newServer(t, completer)
	defer srv.Close()

	payload := []byte(`{
		"id":"evt_cc_1",
		"object":"event",
		"type":"checkout.session.completed",
		"data":{"object":{"id":"cs_test_1","object":"checkout.session","subscription":"sub_123"}}
	}`)
	sig := signPayload(t, payload, time.Now(), testSecret)
	resp := postSigned(t, srv.URL, payload, sig)
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != stdhttp.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if completer.lastArgs.StripeSessionID != "cs_test_1" {
		t.Errorf("session_id: want cs_test_1, got %q", completer.lastArgs.StripeSessionID)
	}
	if completer.lastArgs.StripeSubscriptionID != "sub_123" {
		t.Errorf("subscription_id: want sub_123, got %q", completer.lastArgs.StripeSubscriptionID)
	}
}
