package cutlineservice_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jedi-knights/go-platform/apperrors"

	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/adapters/outbound/cutlineservice"
	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/ports"
)

func baseSubEvent() ports.SubscriptionEvent {
	return ports.SubscriptionEvent{
		TenantID:             "7f3a8b00-0000-0000-0000-000000000001",
		BundleID:             "cutline-tier-pro",
		StripeEventID:        "evt_test_1",
		StripeEventType:      "invoice.payment_failed",
		StripeSubscriptionID: "sub_test_1",
		StripeInvoiceID:      "in_test_1",
		SubscriptionStatus:   "past_due",
	}
}

func TestDispatch_PostsExpectedShape(t *testing.T) {
	rec := &recordedRequest{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.Path = r.URL.Path
		rec.Method = r.Method
		rec.ContentType = r.Header.Get("Content-Type")
		rec.Body, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	a := cutlineservice.NewPlanActivator(srv.URL, srv.Client())

	err := a.Dispatch(context.Background(), baseSubEvent())
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	assertSubDispatchShape(t, rec)
}

func assertSubDispatchShape(t *testing.T, rec *recordedRequest) {
	t.Helper()
	assertSubDispatchHTTPEnvelope(t, rec)
	var wire map[string]any
	if err := json.Unmarshal(rec.Body, &wire); err != nil {
		t.Fatalf("body json: %v", err)
	}
	for _, field := range []string{"tenant_id", "bundle_id", "stripe_event_id", "stripe_event_type", "subscription_status"} {
		if wire[field] == nil || wire[field] == "" {
			t.Errorf("body missing field %q: %v", field, wire)
		}
	}
}

func assertSubDispatchHTTPEnvelope(t *testing.T, rec *recordedRequest) {
	t.Helper()
	if rec.Method != http.MethodPost {
		t.Errorf("Method: want POST, got %q", rec.Method)
	}
	if rec.Path != "/internal/subscription_event" {
		t.Errorf("Path: want /internal/subscription_event, got %q", rec.Path)
	}
	if rec.ContentType != "application/json" {
		t.Errorf("Content-Type: want application/json, got %q", rec.ContentType)
	}
}

func TestDispatch_AcceptedStatusIsNotError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()
	a := cutlineservice.NewPlanActivator(srv.URL, srv.Client())

	if err := a.Dispatch(context.Background(), baseSubEvent()); err != nil {
		t.Fatalf("Dispatch returned error on 202: %v", err)
	}
}

func TestDispatch_RejectsMissingRequiredFields(t *testing.T) {
	a := cutlineservice.NewPlanActivator("http://unused", http.DefaultClient)
	cases := []struct {
		name  string
		event ports.SubscriptionEvent
	}{
		{"missing tenant", ports.SubscriptionEvent{BundleID: "x", StripeEventID: "e", StripeEventType: "t"}},
		{"missing bundle", ports.SubscriptionEvent{TenantID: "t", StripeEventID: "e", StripeEventType: "t"}},
		{"missing event_id", ports.SubscriptionEvent{TenantID: "t", BundleID: "x", StripeEventType: "t"}},
		{"missing event_type", ports.SubscriptionEvent{TenantID: "t", BundleID: "x", StripeEventID: "e"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := a.Dispatch(context.Background(), tc.event)
			if err == nil {
				t.Fatal("expected BadRequest")
			}
			if !apperrors.IsBadRequest(err) {
				t.Errorf("err = %v, want BadRequest", err)
			}
		})
	}
}

func TestDispatch_NonOKStatusReturnsApperror(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"bad_request","message":"bad payload"}`))
	}))
	defer srv.Close()
	a := cutlineservice.NewPlanActivator(srv.URL, srv.Client())

	err := a.Dispatch(context.Background(), baseSubEvent())
	if err == nil {
		t.Fatal("expected error")
	}
	if !apperrors.IsBadRequest(err) {
		t.Errorf("err = %v, want BadRequest", err)
	}
}
