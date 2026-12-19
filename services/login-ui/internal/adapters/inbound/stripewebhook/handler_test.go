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
	calls  atomic.Int32
	lastID string
	result *checkout.AggregateResult
	err    error
}

func (f *fakeCompleter) OnCheckoutCompleted(_ context.Context, sessionID string) (*checkout.AggregateResult, error) {
	f.calls.Add(1)
	f.lastID = sessionID
	if f.err != nil {
		return nil, f.err
	}
	if f.result != nil {
		return f.result, nil
	}
	return &checkout.AggregateResult{
		TenantID:        "t-1",
		StripeSessionID: sessionID,
		Results:         map[string]checkout.Result{},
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
			Logger:        testLogger(),
		}
	}
	for _, tc := range []struct {
		name   string
		mutate func(*stripewebhook.Config)
	}{
		{"empty SigningSecret", func(c *stripewebhook.Config) { c.SigningSecret = "" }},
		{"nil Completer", func(c *stripewebhook.Config) { c.Completer = nil }},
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
