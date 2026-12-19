package checkout_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/ports"
	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/usecase/checkout"
)

// fakeForwarder records the Dispatch call and returns a pre-set
// error. Mirrors fakeProvisioner's shape so the two fan-outs look
// alike at the test-double layer.
type fakeForwarder struct {
	id       string
	calls    atomic.Int32
	err      error
	received []ports.SubscriptionEvent
}

func (f *fakeForwarder) ServiceID() string { return f.id }

func (f *fakeForwarder) Dispatch(_ context.Context, event ports.SubscriptionEvent) error {
	f.calls.Add(1)
	f.received = append(f.received, event)
	return f.err
}

func TestOnCheckoutCompleted_SeedsSubscriptionStoreWhenSubIDPresent(t *testing.T) {
	cutline := &fakeProvisioner{id: "cutline"}
	fwd := &fakeForwarder{id: "cutline"}
	agg := buildAggregatorWithForwarder(t, cutline, fwd)
	seedCheckout(t, agg, "sub_xyz")

	result, err := agg.OnSubscriptionLifecycle(context.Background(), checkout.LifecycleEvent{
		StripeEventID:        "evt_1",
		StripeEventType:      "invoice.payment_failed",
		StripeSubscriptionID: "sub_xyz",
		StripeInvoiceID:      "in_1",
		SubscriptionStatus:   "past_due",
	})
	if err != nil {
		t.Fatalf("OnSubscriptionLifecycle: %v", err)
	}
	if result.HasFailures {
		t.Error("unexpected HasFailures")
	}
	if fwd.calls.Load() != 1 {
		t.Fatalf("forwarder calls = %d, want 1", fwd.calls.Load())
	}
	assertForwarderEvent(t, fwd.received[0], "cutline-tier-pro", "invoice.payment_failed", "past_due")
}

// buildAggregatorWithForwarder wires an aggregator that carries
// both a provisioner and a forwarder for cutline-tier-pro. Used by
// the lifecycle tests so each test stays small (gocyclo cap).
func buildAggregatorWithForwarder(t *testing.T, p *fakeProvisioner, f *fakeForwarder) *checkout.Aggregator {
	t.Helper()
	agg, _ := newAggregator(t, map[string]ports.ServiceProvisioner{
		"cutline-tier-pro": p,
	}, withForwarders(map[string]ports.SubscriptionEventForwarder{
		"cutline-tier-pro": f,
	}))
	return agg
}

// seedCheckout runs OpenCheckout + OnCheckoutCompleted against the
// aggregator so the subscription store carries (subID → tenant +
// bundles). Returns no values — the lifecycle tests assert against
// aggregator state directly.
func seedCheckout(t *testing.T, agg *checkout.Aggregator, subID string) {
	t.Helper()
	open, err := agg.OpenCheckout(context.Background(), singleBundleOpenRequest())
	if err != nil {
		t.Fatalf("OpenCheckout: %v", err)
	}
	_, err = agg.OnCheckoutCompleted(context.Background(), checkout.CheckoutCompletedEvent{
		StripeSessionID:      open.StripeSessionID,
		StripeSubscriptionID: subID,
	})
	if err != nil {
		t.Fatalf("OnCheckoutCompleted: %v", err)
	}
}

// assertForwarderEvent checks the load-bearing fields of the event
// the forwarder received. Centralised so each lifecycle test stays
// small.
func assertForwarderEvent(t *testing.T, got ports.SubscriptionEvent, wantBundle, wantType, wantStatus string) {
	t.Helper()
	if got.TenantID != "7f3a8b00-0000-0000-0000-000000000001" {
		t.Errorf("TenantID: got %q", got.TenantID)
	}
	if got.BundleID != wantBundle {
		t.Errorf("BundleID: want %q, got %q", wantBundle, got.BundleID)
	}
	if got.StripeEventType != wantType {
		t.Errorf("StripeEventType: want %q, got %q", wantType, got.StripeEventType)
	}
	if got.SubscriptionStatus != wantStatus {
		t.Errorf("SubscriptionStatus: want %q, got %q", wantStatus, got.SubscriptionStatus)
	}
}

func TestOnSubscriptionLifecycle_UnknownSubscriptionIsNotFound(t *testing.T) {
	agg, _ := newAggregator(t, map[string]ports.ServiceProvisioner{})
	_, err := agg.OnSubscriptionLifecycle(context.Background(), checkout.LifecycleEvent{
		StripeEventID:        "evt_1",
		StripeEventType:      "invoice.paid",
		StripeSubscriptionID: "sub_missing",
	})
	if !errors.Is(err, checkout.ErrSubscriptionNotFound) {
		t.Fatalf("err = %v, want ErrSubscriptionNotFound", err)
	}
}

func TestOnSubscriptionLifecycle_ForwarderErrorRecordsFailure(t *testing.T) {
	cutline := &fakeProvisioner{id: "cutline"}
	fwd := &fakeForwarder{id: "cutline", err: errors.New("cutline down")}
	agg, _ := newAggregator(t, map[string]ports.ServiceProvisioner{
		"cutline-tier-pro": cutline,
	}, withForwarders(map[string]ports.SubscriptionEventForwarder{
		"cutline-tier-pro": fwd,
	}))

	open, err := agg.OpenCheckout(context.Background(), singleBundleOpenRequest())
	if err != nil {
		t.Fatalf("OpenCheckout: %v", err)
	}
	_, err = agg.OnCheckoutCompleted(context.Background(), checkout.CheckoutCompletedEvent{
		StripeSessionID:      open.StripeSessionID,
		StripeSubscriptionID: "sub_1",
	})
	if err != nil {
		t.Fatalf("OnCheckoutCompleted: %v", err)
	}

	result, err := agg.OnSubscriptionLifecycle(context.Background(), checkout.LifecycleEvent{
		StripeEventID:        "evt_1",
		StripeEventType:      "invoice.payment_failed",
		StripeSubscriptionID: "sub_1",
		SubscriptionStatus:   "past_due",
	})
	if err != nil {
		t.Fatalf("OnSubscriptionLifecycle: %v", err)
	}
	if !result.HasFailures {
		t.Fatal("expected HasFailures when forwarder errored")
	}
	entry := result.Results["cutline-tier-pro"]
	if entry.Err == nil {
		t.Error("expected per-bundle Err on failure")
	}
}

func TestOnSubscriptionLifecycle_MissingForwarderRecordsFailure(t *testing.T) {
	// Seed the store, but the forwarder dispatcher has no entry —
	// composition-root drift between OnCheckoutCompleted and this
	// call. The aggregator records the bundle-level failure and
	// surfaces HasFailures.
	cutline := &fakeProvisioner{id: "cutline"}
	agg, _ := newAggregator(t, map[string]ports.ServiceProvisioner{
		"cutline-tier-pro": cutline,
	})
	open, err := agg.OpenCheckout(context.Background(), singleBundleOpenRequest())
	if err != nil {
		t.Fatalf("OpenCheckout: %v", err)
	}
	_, err = agg.OnCheckoutCompleted(context.Background(), checkout.CheckoutCompletedEvent{
		StripeSessionID:      open.StripeSessionID,
		StripeSubscriptionID: "sub_1",
	})
	if err != nil {
		t.Fatalf("OnCheckoutCompleted: %v", err)
	}

	result, err := agg.OnSubscriptionLifecycle(context.Background(), checkout.LifecycleEvent{
		StripeEventID:        "evt_1",
		StripeEventType:      "invoice.payment_failed",
		StripeSubscriptionID: "sub_1",
		SubscriptionStatus:   "past_due",
	})
	if err != nil {
		t.Fatalf("OnSubscriptionLifecycle: %v", err)
	}
	if !result.HasFailures {
		t.Fatal("expected HasFailures when no forwarder is wired")
	}
}

func TestOnSubscriptionLifecycle_RejectsMissingRequiredFields(t *testing.T) {
	agg, _ := newAggregator(t, map[string]ports.ServiceProvisioner{})
	cases := []struct {
		name  string
		event checkout.LifecycleEvent
	}{
		{"missing event_id", checkout.LifecycleEvent{StripeEventType: "invoice.paid", StripeSubscriptionID: "sub_1"}},
		{"missing event_type", checkout.LifecycleEvent{StripeEventID: "evt_1", StripeSubscriptionID: "sub_1"}},
		{"missing sub_id", checkout.LifecycleEvent{StripeEventID: "evt_1", StripeEventType: "invoice.paid"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := agg.OnSubscriptionLifecycle(context.Background(), tc.event)
			if err == nil {
				t.Fatal("expected BadRequest error")
			}
		})
	}
}

// withForwarders is a Config opt that overrides the default empty
// forwarder dispatcher.
func withForwarders(m map[string]ports.SubscriptionEventForwarder) func(*checkout.Config) {
	return func(cfg *checkout.Config) {
		cfg.Forwarders = checkout.StaticForwarderDispatcher(m)
	}
}

// singleBundleOpenRequest is a one-bundle openRequest for the
// lifecycle tests that only wire cutline so the aggregator does not
// refuse the second (holocron) bundle at validation time.
func singleBundleOpenRequest() checkout.OpenCheckoutRequest {
	req := openRequest()
	req.BundleIDs = []string{"cutline-tier-pro"}
	return req
}
