package checkout_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/jedi-knights/go-platform/apperrors"

	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/ports"
	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/usecase/checkout"
)

// ---- test doubles --------------------------------------------------

type fakeStripe struct {
	calls   atomic.Int32
	lastReq ports.OpenStripeSessionRequest
	session *ports.StripeSession
	err     error
}

func (f *fakeStripe) OpenSession(_ context.Context, req ports.OpenStripeSessionRequest) (*ports.StripeSession, error) {
	f.calls.Add(1)
	f.lastReq = req
	if f.err != nil {
		return nil, f.err
	}
	if f.session != nil {
		return f.session, nil
	}
	return &ports.StripeSession{ID: "cs_test_default", URL: "https://stripe.example/cs_test_default"}, nil
}

type fakeProvisioner struct {
	id       string
	calls    atomic.Int32
	err      error
	response *ports.ProvisionResponse
	received []ports.ProvisionRequest
	mu       sync.Mutex
}

func (f *fakeProvisioner) ServiceID() string { return f.id }

func (f *fakeProvisioner) Provision(_ context.Context, req ports.ProvisionRequest) (*ports.ProvisionResponse, error) {
	f.calls.Add(1)
	f.mu.Lock()
	f.received = append(f.received, req)
	f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	if f.response != nil {
		return f.response, nil
	}
	return &ports.ProvisionResponse{ServiceID: f.id, Created: true}, nil
}

// ---- fixtures ------------------------------------------------------

func newAggregator(t *testing.T, provisioners map[string]ports.ServiceProvisioner, opts ...func(*checkout.Config)) (*checkout.Aggregator, *fakeStripe) {
	t.Helper()
	stripe := &fakeStripe{}
	cfg := checkout.Config{
		Stripe:        stripe,
		Dispatcher:    checkout.StaticDispatcher(provisioners),
		Forwarders:    checkout.StaticForwarderDispatcher{},
		Prices:        defaultPriceMap(),
		Pending:       checkout.NewMemoryPendingStore(),
		Subscriptions: checkout.NewMemorySubscriptionStore(),
	}
	for _, opt := range opts {
		opt(&cfg)
	}
	return checkout.New(cfg), stripe
}

func defaultPriceMap() checkout.BundlePriceMap {
	return checkout.BundlePriceMap{
		"cutline-tier-pro":    "price_cutline_pro",
		"holocron-broker-pro": "price_holocron_pro",
		"oauth-pro":           "price_oauth_pro",
	}
}

func openRequest() checkout.OpenCheckoutRequest {
	return checkout.OpenCheckoutRequest{
		TenantID:   "7f3a8b00-0000-0000-0000-000000000001",
		Email:      "ops@acme.test",
		BundleIDs:  []string{"cutline-tier-pro", "holocron-broker-pro"},
		SuccessURL: "https://login.example/signup/success",
		CancelURL:  "https://login.example/signup/cancel",
	}
}

// ---- OpenCheckout --------------------------------------------------

func TestOpenCheckout_ReturnsStripeURLAndPersistsRecord(t *testing.T) {
	// Arrange
	cutline := &fakeProvisioner{id: "cutline"}
	holocron := &fakeProvisioner{id: "holocron"}
	agg, stripe := newAggregator(t, map[string]ports.ServiceProvisioner{
		"cutline-tier-pro":    cutline,
		"holocron-broker-pro": holocron,
	})
	stripe.session = &ports.StripeSession{ID: "cs_test_abc", URL: "https://stripe.example/cs_test_abc"}

	// Act
	resp, err := agg.OpenCheckout(context.Background(), openRequest())

	// Assert
	if err != nil {
		t.Fatalf("OpenCheckout: %v", err)
	}
	if resp.StripeSessionID != "cs_test_abc" {
		t.Errorf("StripeSessionID = %q", resp.StripeSessionID)
	}
	if resp.URL != "https://stripe.example/cs_test_abc" {
		t.Errorf("URL = %q", resp.URL)
	}
	if stripe.calls.Load() != 1 {
		t.Errorf("stripe OpenSession calls = %d, want 1", stripe.calls.Load())
	}
	// Provisioners are NOT called during OpenCheckout — that happens
	// on the webhook. Load-bearing: don't mint OAuth clients until
	// the customer has paid.
	if cutline.calls.Load() != 0 || holocron.calls.Load() != 0 {
		t.Errorf("provisioners called during OpenCheckout: cutline=%d holocron=%d",
			cutline.calls.Load(), holocron.calls.Load())
	}
}

func TestOpenCheckout_PassesCorrectLineItemsToStripe(t *testing.T) {
	// Arrange
	cutline := &fakeProvisioner{id: "cutline"}
	holocron := &fakeProvisioner{id: "holocron"}
	agg, stripe := newAggregator(t, map[string]ports.ServiceProvisioner{
		"cutline-tier-pro":    cutline,
		"holocron-broker-pro": holocron,
	})

	// Act
	_, err := agg.OpenCheckout(context.Background(), openRequest())
	if err != nil {
		t.Fatalf("OpenCheckout: %v", err)
	}

	// Assert — line items resolve through the BundlePriceMap and
	// each one carries its bundle_id for downstream audit.
	if len(stripe.lastReq.LineItems) != 2 {
		t.Fatalf("len(LineItems) = %d, want 2", len(stripe.lastReq.LineItems))
	}
	byBundle := map[string]ports.StripeLineItem{}
	for _, li := range stripe.lastReq.LineItems {
		byBundle[li.BundleID] = li
	}
	if byBundle["cutline-tier-pro"].PriceID != "price_cutline_pro" {
		t.Errorf("cutline price = %q", byBundle["cutline-tier-pro"].PriceID)
	}
	if byBundle["holocron-broker-pro"].PriceID != "price_holocron_pro" {
		t.Errorf("holocron price = %q", byBundle["holocron-broker-pro"].PriceID)
	}
	if byBundle["cutline-tier-pro"].Quantity != 1 {
		t.Errorf("cutline quantity = %d, want 1", byBundle["cutline-tier-pro"].Quantity)
	}
}

func TestOpenCheckout_RejectsUnknownBundle(t *testing.T) {
	// Arrange
	cutline := &fakeProvisioner{id: "cutline"}
	agg, stripe := newAggregator(t, map[string]ports.ServiceProvisioner{
		"cutline-tier-pro": cutline,
	})
	req := openRequest()
	req.BundleIDs = []string{"cutline-tier-pro", "not-a-real-bundle"}

	// Act
	_, err := agg.OpenCheckout(context.Background(), req)

	// Assert
	if !apperrors.IsBadRequest(err) {
		t.Fatalf("expected BadRequest, got %v", err)
	}
	if stripe.calls.Load() != 0 {
		t.Error("Stripe called even though bundle validation failed")
	}
}

func TestOpenCheckout_RejectsBundleWithoutProvisioner(t *testing.T) {
	// Arrange — price is wired but no provisioner for the bundle;
	// composition root is incoherent.
	agg, stripe := newAggregator(t, map[string]ports.ServiceProvisioner{
		// deliberately empty
	})
	req := openRequest()
	req.BundleIDs = []string{"cutline-tier-pro"}

	// Act
	_, err := agg.OpenCheckout(context.Background(), req)

	// Assert
	if !apperrors.IsBadRequest(err) {
		t.Fatalf("expected BadRequest, got %v", err)
	}
	if stripe.calls.Load() != 0 {
		t.Error("Stripe called even though provisioner is missing")
	}
}

func TestOpenCheckout_RejectsEmptyFields(t *testing.T) {
	// Arrange
	cutline := &fakeProvisioner{id: "cutline"}
	agg, _ := newAggregator(t, map[string]ports.ServiceProvisioner{
		"cutline-tier-pro": cutline,
	})

	for _, tc := range []struct {
		name   string
		mutate func(*checkout.OpenCheckoutRequest)
	}{
		{"empty tenant_id", func(r *checkout.OpenCheckoutRequest) { r.TenantID = "" }},
		{"empty email", func(r *checkout.OpenCheckoutRequest) { r.Email = "" }},
		{"empty bundles", func(r *checkout.OpenCheckoutRequest) { r.BundleIDs = nil }},
		{"empty success_url", func(r *checkout.OpenCheckoutRequest) { r.SuccessURL = "" }},
		{"empty cancel_url", func(r *checkout.OpenCheckoutRequest) { r.CancelURL = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := openRequest()
			tc.mutate(&req)
			_, err := agg.OpenCheckout(context.Background(), req)
			if !apperrors.IsBadRequest(err) {
				t.Errorf("expected BadRequest for %s, got %v", tc.name, err)
			}
		})
	}
}

// ---- OnCheckoutCompleted ------------------------------------------

func TestOnCheckoutCompleted_FansOutToEveryProvisioner(t *testing.T) {
	// Arrange
	cutline := &fakeProvisioner{id: "cutline"}
	holocron := &fakeProvisioner{id: "holocron"}
	agg, _ := newAggregator(t, map[string]ports.ServiceProvisioner{
		"cutline-tier-pro":    cutline,
		"holocron-broker-pro": holocron,
	})
	open, err := agg.OpenCheckout(context.Background(), openRequest())
	if err != nil {
		t.Fatalf("OpenCheckout: %v", err)
	}

	// Act
	result, err := agg.OnCheckoutCompleted(context.Background(), checkout.CheckoutCompletedEvent{StripeSessionID: open.StripeSessionID})

	// Assert
	if err != nil {
		t.Fatalf("OnCheckoutCompleted: %v", err)
	}
	if result.HasFailures {
		t.Errorf("unexpected failures: %+v", result)
	}
	if cutline.calls.Load() != 1 {
		t.Errorf("cutline calls = %d, want 1", cutline.calls.Load())
	}
	if holocron.calls.Load() != 1 {
		t.Errorf("holocron calls = %d, want 1", holocron.calls.Load())
	}
}

func TestOnCheckoutCompleted_PassesCorrectRequestFields(t *testing.T) {
	// Each provisioner must receive the tenant + session id so an
	// idempotent replay from the webhook retry converges on the
	// existing row. Extracted from the fan-out test so each
	// assertion stays legible.
	cutline := &fakeProvisioner{id: "cutline"}
	agg, _ := newAggregator(t, map[string]ports.ServiceProvisioner{
		"cutline-tier-pro": cutline,
	})
	req := openRequest()
	req.BundleIDs = []string{"cutline-tier-pro"}
	open, err := agg.OpenCheckout(context.Background(), req)
	if err != nil {
		t.Fatalf("OpenCheckout: %v", err)
	}

	// Act
	if _, err := agg.OnCheckoutCompleted(context.Background(), checkout.CheckoutCompletedEvent{StripeSessionID: open.StripeSessionID}); err != nil {
		t.Fatalf("OnCheckoutCompleted: %v", err)
	}

	// Assert
	got := cutline.received[0]
	assertProvisionRequestFields(t, got, "cutline-tier-pro", req.TenantID, open.StripeSessionID, req.Email)
}

func assertProvisionRequestFields(t *testing.T, got ports.ProvisionRequest, bundleID, tenantID, sessionID, email string) {
	t.Helper()
	if got.TenantID != tenantID {
		t.Errorf("TenantID = %q, want %q", got.TenantID, tenantID)
	}
	if got.StripeSessionID != sessionID {
		t.Errorf("StripeSessionID = %q, want %q", got.StripeSessionID, sessionID)
	}
	if got.BundleID != bundleID {
		t.Errorf("BundleID = %q, want %q", got.BundleID, bundleID)
	}
	if got.Email != email {
		t.Errorf("Email = %q, want %q", got.Email, email)
	}
}

// runPartialFailure sets up one succeeding + one failing provisioner
// and returns the AggregateResult so sibling tests can each assert
// one facet. Centralised so each facet stays under the gocyclo cap.
func runPartialFailure(t *testing.T) *checkout.AggregateResult {
	t.Helper()
	cutline := &fakeProvisioner{id: "cutline", response: &ports.ProvisionResponse{ServiceID: "cutline", Created: true, PlanTier: "pro"}}
	holocron := &fakeProvisioner{id: "holocron", err: apperrors.New(apperrors.ErrCodeInternal, "broker unreachable")}
	agg, _ := newAggregator(t, map[string]ports.ServiceProvisioner{
		"cutline-tier-pro":    cutline,
		"holocron-broker-pro": holocron,
	})
	open, err := agg.OpenCheckout(context.Background(), openRequest())
	if err != nil {
		t.Fatalf("OpenCheckout: %v", err)
	}
	result, err := agg.OnCheckoutCompleted(context.Background(), checkout.CheckoutCompletedEvent{StripeSessionID: open.StripeSessionID})
	if err != nil {
		t.Fatalf("unexpected top-level error: %v", err)
	}
	return result
}

func TestOnCheckoutCompleted_PartialFailureSetsHasFailures(t *testing.T) {
	result := runPartialFailure(t)
	if !result.HasFailures {
		t.Error("HasFailures should be true when one provisioner failed")
	}
}

func TestOnCheckoutCompleted_PartialFailureKeepsSuccessfulResult(t *testing.T) {
	// Cutline succeeded — its response must be present so the webhook
	// retry path converges on the already-provisioned bundle.
	result := runPartialFailure(t)
	r, ok := result.Results["cutline-tier-pro"]
	if !ok {
		t.Fatal("cutline result missing")
	}
	if r.Err != nil {
		t.Errorf("cutline unexpected err: %v", r.Err)
	}
	if r.Response == nil || r.Response.PlanTier != "pro" {
		t.Errorf("cutline response = %+v, want PlanTier=pro", r.Response)
	}
}

func TestOnCheckoutCompleted_PartialFailureKeepsFailedResult(t *testing.T) {
	// Holocron failed — its result must carry the error and no
	// Response so the webhook caller can retry just that bundle.
	result := runPartialFailure(t)
	r, ok := result.Results["holocron-broker-pro"]
	if !ok {
		t.Fatal("holocron result missing")
	}
	if r.Err == nil {
		t.Error("holocron result should carry Err")
	}
	if r.Response != nil {
		t.Error("holocron result should carry no Response on failure")
	}
}

func TestOnCheckoutCompleted_UnknownSessionIsNotFound(t *testing.T) {
	// Arrange
	agg, _ := newAggregator(t, map[string]ports.ServiceProvisioner{})

	// Act
	_, err := agg.OnCheckoutCompleted(context.Background(), checkout.CheckoutCompletedEvent{StripeSessionID: "cs_test_missing"})

	// Assert — maps to ErrSessionNotFound so the webhook handler can
	// return 404 and Stripe stops retrying.
	if !errors.Is(err, checkout.ErrSessionNotFound) {
		t.Errorf("expected ErrSessionNotFound, got %v", err)
	}
}

func TestOnCheckoutCompleted_MissingProvisionerAfterOpenRecordsAsFailure(t *testing.T) {
	// Arrange — provisioner set at OpenCheckout time, removed before
	// the webhook fires. Composition-root drift is improbable but
	// not impossible; make sure the aggregator reports it rather
	// than hanging or panicking.
	cutline := &fakeProvisioner{id: "cutline"}
	agg, _ := newAggregator(t, map[string]ports.ServiceProvisioner{
		"cutline-tier-pro": cutline,
	})
	open, err := agg.OpenCheckout(context.Background(), checkout.OpenCheckoutRequest{
		TenantID:   "t-1",
		Email:      "a@test",
		BundleIDs:  []string{"cutline-tier-pro"},
		SuccessURL: "https://x",
		CancelURL:  "https://y",
	})
	if err != nil {
		t.Fatalf("OpenCheckout: %v", err)
	}
	// Reassign the aggregator with no provisioners — simulates drift.
	agg2, _ := newAggregator(t, map[string]ports.ServiceProvisioner{})
	// Reuse the same pending store by writing the pending record
	// into the fresh aggregator. We use the raw store here to keep
	// the test deterministic.
	rawStore := checkout.NewMemoryPendingStore()
	_ = rawStore.Put(context.Background(), checkout.PendingRecord{
		StripeSessionID: open.StripeSessionID,
		TenantID:        "t-1",
		Email:           "a@test",
		BundleIDs:       []string{"cutline-tier-pro"},
	})
	agg3 := checkout.New(checkout.Config{
		Stripe:        &fakeStripe{},
		Dispatcher:    checkout.StaticDispatcher{},
		Forwarders:    checkout.StaticForwarderDispatcher{},
		Prices:        defaultPriceMap(),
		Pending:       rawStore,
		Subscriptions: checkout.NewMemorySubscriptionStore(),
	})
	_ = agg2

	// Act
	result, err := agg3.OnCheckoutCompleted(context.Background(), checkout.CheckoutCompletedEvent{StripeSessionID: open.StripeSessionID})

	// Assert
	if err != nil {
		t.Fatalf("unexpected top-level error: %v", err)
	}
	if !result.HasFailures {
		t.Error("expected HasFailures when provisioner missing after OpenCheckout")
	}
	r := result.Results["cutline-tier-pro"]
	if r.Err == nil || !apperrors.IsBadRequest(r.Err) {
		t.Errorf("expected BadRequest in result Err, got %v", r.Err)
	}
}

// ---- MemoryPendingStore -------------------------------------------

func TestMemoryPendingStore_GetReturnsCopyNotReference(t *testing.T) {
	// Arrange
	store := checkout.NewMemoryPendingStore()
	_ = store.Put(context.Background(), checkout.PendingRecord{
		StripeSessionID: "cs_test",
		TenantID:        "t-1",
		Email:           "a@test",
		BundleIDs:       []string{"cutline-tier-pro"},
	})

	// Act
	got1, err := store.Get(context.Background(), "cs_test")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	// Mutate the returned slice — should NOT affect subsequent Gets.
	got1.BundleIDs[0] = "mutated"
	got2, err := store.Get(context.Background(), "cs_test")
	if err != nil {
		t.Fatalf("Get (second): %v", err)
	}

	// Assert
	if got2.BundleIDs[0] != "cutline-tier-pro" {
		t.Errorf("internal state mutated: got %q", got2.BundleIDs[0])
	}
}

func TestMemoryPendingStore_DeleteIsIdempotent(t *testing.T) {
	// Arrange
	store := checkout.NewMemoryPendingStore()

	// Act — delete a key that never existed.
	err := store.Delete(context.Background(), "cs_never_existed")

	// Assert — no error. Webhook replays can double-delete without
	// surfacing a confusing 500.
	if err != nil {
		t.Errorf("Delete should be idempotent, got %v", err)
	}
}

// ---- New / constructor --------------------------------------------

func TestNew_PanicsOnMissingDependency(t *testing.T) {
	validCfg := func() checkout.Config {
		return checkout.Config{
			Stripe:     &fakeStripe{},
			Dispatcher: checkout.StaticDispatcher{},
			Prices:     defaultPriceMap(),
			Pending:    checkout.NewMemoryPendingStore(),
		}
	}

	for _, tc := range []struct {
		name   string
		mutate func(*checkout.Config)
	}{
		{"nil Stripe", func(c *checkout.Config) { c.Stripe = nil }},
		{"nil Dispatcher", func(c *checkout.Config) { c.Dispatcher = nil }},
		{"nil Prices", func(c *checkout.Config) { c.Prices = nil }},
		{"nil Pending", func(c *checkout.Config) { c.Pending = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validCfg()
			tc.mutate(&cfg)
			defer func() {
				if r := recover(); r == nil {
					t.Errorf("expected panic for %s, got none", tc.name)
				}
			}()
			_ = checkout.New(cfg)
		})
	}
}
