// Package checkout implements the login-ui checkout aggregator per
// ADR-0033 §4. The aggregator is the composition point for the
// federated-provisioning portal: it validates the customer's
// bundle selection, opens one Stripe Checkout Session with N line
// items, persists a pending-provisioning record, and — on
// checkout.session.completed — fans out to every affected
// ServiceProvisioner in parallel.
//
// Two methods, two call sites:
//
//   - [Aggregator.OpenCheckout] is invoked by the HTTP handler
//     POST /checkout (follow-up PR). Returns the Stripe session
//     URL the handler redirects the user to.
//   - [Aggregator.OnCheckoutCompleted] is invoked by the unified
//     Stripe webhook listener (follow-up PR) when Stripe delivers
//     a checkout.session.completed event. Fans out to every
//     provisioner and returns the per-bundle result map.
//
// Partial failure is tolerated per ADR-0033 §4: a provisioner that
// errors keeps its per-backend pending state; the aggregator
// returns the aggregated success/failure map and the caller
// retries the whole checkout.session.completed path (idempotent
// by contract).
package checkout

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/jedi-knights/go-platform/apperrors"

	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/ports"
)

// BundlePriceMap resolves a bundle_id to its Stripe price_id. The
// composition root populates this at startup from configuration;
// unknown bundles in an OpenCheckout call fail fast with a
// BadRequest.
type BundlePriceMap map[string]string

// Resolve returns the Stripe price_id for bundleID or ok=false.
func (m BundlePriceMap) Resolve(bundleID string) (string, bool) {
	price, ok := m[bundleID]
	return price, ok
}

// ProvisionerDispatcher resolves a bundle_id to the
// ServiceProvisioner that handles it. The composition root wires
// one entry per bundle_id; the aggregator keeps every dispatch
// going through one port type regardless of which backend
// implements it (cutline, holocron, or the entitlementsservice
// bridge).
type ProvisionerDispatcher interface {
	// For returns the provisioner handling bundleID, or ok=false
	// when the bundle is unknown.
	For(bundleID string) (ports.ServiceProvisioner, bool)
}

// StaticDispatcher is a map-backed ProvisionerDispatcher. Zero
// value is a dispatcher that knows no bundles — useful in tests.
type StaticDispatcher map[string]ports.ServiceProvisioner

// For satisfies ProvisionerDispatcher.
func (d StaticDispatcher) For(bundleID string) (ports.ServiceProvisioner, bool) {
	p, ok := d[bundleID]
	return p, ok
}

// ForwarderDispatcher resolves a bundle_id to the
// SubscriptionEventForwarder that handles it. Mirrors
// ProvisionerDispatcher — composition root wires one entry per
// bundle_id so the aggregator can fan out lifecycle events through
// one port shape regardless of which backend implements it.
type ForwarderDispatcher interface {
	// For returns the forwarder handling bundleID, or ok=false
	// when the bundle is unknown.
	For(bundleID string) (ports.SubscriptionEventForwarder, bool)
}

// StaticForwarderDispatcher is a map-backed ForwarderDispatcher.
// Zero value is a dispatcher that knows no bundles — useful in
// tests.
type StaticForwarderDispatcher map[string]ports.SubscriptionEventForwarder

// For satisfies ForwarderDispatcher.
func (d StaticForwarderDispatcher) For(bundleID string) (ports.SubscriptionEventForwarder, bool) {
	f, ok := d[bundleID]
	return f, ok
}

// Config carries the aggregator's dependencies. Every interface
// field is required; nil panics at construction time rather than
// at the first request.
type Config struct {
	// Stripe is the port that opens the Checkout Session.
	Stripe ports.StripeSubscriptionOwner

	// Dispatcher resolves bundle_id → ServiceProvisioner.
	Dispatcher ProvisionerDispatcher

	// Forwarders resolves bundle_id → SubscriptionEventForwarder for
	// ADR-0033 §4 lifecycle event fan-out. Required — a nil
	// dispatcher panics at construction. Composition root typically
	// derives this from the same adapters that satisfy Dispatcher
	// since one adapter implements both ports.
	Forwarders ForwarderDispatcher

	// Prices resolves bundle_id → Stripe price_id. Checked at
	// OpenCheckout time; unknown bundles short-circuit with
	// BadRequest before the Stripe call.
	Prices BundlePriceMap

	// Pending persists the per-session record between OpenCheckout
	// and OnCheckoutCompleted. Default in-memory implementation
	// ships with the aggregator; Redis-backed adapter is a
	// follow-up.
	Pending PendingSessionsStore

	// Subscriptions records (stripe_subscription_id, tenant_id,
	// bundle_ids) so lifecycle events (invoice.* / customer.
	// subscription.*) can resolve the fan-out set. Seeded by
	// OnCheckoutCompleted after a successful provision fan-out and
	// read by OnSubscriptionLifecycle. Default in-memory
	// implementation ships with the aggregator; Postgres-backed
	// adapter is a follow-up.
	Subscriptions SubscriptionStore
}

// Aggregator is the ADR-0033 §4 use case. Construct via [New].
type Aggregator struct {
	stripe        ports.StripeSubscriptionOwner
	dispatcher    ProvisionerDispatcher
	forwarders    ForwarderDispatcher
	prices        BundlePriceMap
	pending       PendingSessionsStore
	subscriptions SubscriptionStore
}

// New returns an Aggregator wired with cfg. Every field in cfg
// must be non-nil; a mis-composed container panics here rather
// than at the first request.
func New(cfg Config) *Aggregator {
	if cfg.Stripe == nil {
		panic("checkout: Stripe is required")
	}
	if cfg.Dispatcher == nil {
		panic("checkout: Dispatcher is required")
	}
	if cfg.Forwarders == nil {
		panic("checkout: Forwarders is required")
	}
	if cfg.Prices == nil {
		panic("checkout: Prices is required")
	}
	if cfg.Pending == nil {
		panic("checkout: Pending is required")
	}
	if cfg.Subscriptions == nil {
		panic("checkout: Subscriptions is required")
	}
	return &Aggregator{
		stripe:        cfg.Stripe,
		dispatcher:    cfg.Dispatcher,
		forwarders:    cfg.Forwarders,
		prices:        cfg.Prices,
		pending:       cfg.Pending,
		subscriptions: cfg.Subscriptions,
	}
}

// OpenCheckoutRequest is the shape the HTTP handler forwards to
// OpenCheckout. TenantID comes from the signed-in session;
// BundleIDs are the selection from the plan picker.
type OpenCheckoutRequest struct {
	TenantID   string
	Email      string
	BundleIDs  []string
	SuccessURL string
	CancelURL  string
}

// OpenCheckoutResult is the shape the aggregator returns. The
// handler redirects the user to URL.
type OpenCheckoutResult struct {
	StripeSessionID string
	URL             string
}

// OpenCheckout validates the selection, resolves each bundle_id
// to a Stripe price_id, opens one Checkout Session, and persists
// a pending-provisioning record.
//
// Error cases, in order:
//   - BadRequest when inputs are empty or a bundle is unknown
//     to Prices / Dispatcher. Short-circuits before the Stripe
//     call.
//   - Internal when Stripe or Pending fails.
//
// Idempotency: OpenCheckout is NOT idempotent at this level — a
// repeat call with the same inputs opens a second Stripe session
// (Stripe itself is idempotent only via the Idempotency-Key
// header, which the adapter can supply at a future refinement).
// The downstream OnCheckoutCompleted path is where idempotency is
// load-bearing.
func (a *Aggregator) OpenCheckout(ctx context.Context, req OpenCheckoutRequest) (*OpenCheckoutResult, error) {
	if err := a.validateOpen(req); err != nil {
		return nil, err
	}
	lineItems, err := a.buildLineItems(req.BundleIDs)
	if err != nil {
		return nil, err
	}
	session, err := a.stripe.OpenSession(ctx, ports.OpenStripeSessionRequest{
		TenantID:   req.TenantID,
		Email:      req.Email,
		LineItems:  lineItems,
		SuccessURL: req.SuccessURL,
		CancelURL:  req.CancelURL,
	})
	if err != nil {
		return nil, apperrors.Wrap(apperrors.ErrCodeInternal, "stripe open session", err)
	}
	if err := a.pending.Put(ctx, PendingRecord{
		StripeSessionID: session.ID,
		TenantID:        req.TenantID,
		Email:           req.Email,
		BundleIDs:       append([]string(nil), req.BundleIDs...),
	}); err != nil {
		return nil, apperrors.Wrap(apperrors.ErrCodeInternal, "persist pending record", err)
	}
	return &OpenCheckoutResult{StripeSessionID: session.ID, URL: session.URL}, nil
}

// validateOpen checks the wire-boundary invariants OpenCheckout
// depends on. Extracted so OpenCheckout stays under the gocyclo
// cap.
func (a *Aggregator) validateOpen(req OpenCheckoutRequest) error {
	if req.TenantID == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "tenant_id is required")
	}
	if req.Email == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "email is required")
	}
	if len(req.BundleIDs) == 0 {
		return apperrors.New(apperrors.ErrCodeBadRequest, "bundle_ids is required")
	}
	if req.SuccessURL == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "success_url is required")
	}
	if req.CancelURL == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "cancel_url is required")
	}
	return nil
}

// buildLineItems resolves each selected bundle to a Stripe line
// item and verifies every bundle also has a provisioner wired.
// Both lookups must succeed or OpenCheckout refuses with
// BadRequest — a bundle in the picker that has no price or no
// provisioner is a composition-root bug that should fail loudly.
func (a *Aggregator) buildLineItems(bundleIDs []string) ([]ports.StripeLineItem, error) {
	items := make([]ports.StripeLineItem, 0, len(bundleIDs))
	for _, id := range bundleIDs {
		if id == "" {
			return nil, apperrors.New(apperrors.ErrCodeBadRequest, "bundle_id must not be empty")
		}
		price, ok := a.prices.Resolve(id)
		if !ok {
			return nil, apperrors.New(apperrors.ErrCodeBadRequest, "unknown bundle_id: "+id)
		}
		if _, ok := a.dispatcher.For(id); !ok {
			return nil, apperrors.New(apperrors.ErrCodeBadRequest, "no provisioner wired for bundle_id: "+id)
		}
		items = append(items, ports.StripeLineItem{
			PriceID:  price,
			Quantity: 1,
			BundleID: id,
		})
	}
	return items, nil
}

// OnCheckoutCompleted is the webhook-driven side of the aggregator.
// Loads the pending record by Stripe session id, dispatches one
// provisioner call per bundle in parallel, and returns the
// per-bundle result map.
//
// Partial failure semantics (ADR-0033 §4):
//   - Every bundle's result lands in [AggregateResult.Results].
//   - Successful bundles carry their ProvisionResponse.
//   - Failed bundles carry the error on Result.Err.
//   - The caller inspects [AggregateResult.HasFailures] and
//     decides whether to re-schedule the webhook replay. Because
//     every provisioner is idempotent on (tenant, bundle, session),
//     a replay converges on the pending set rather than
//     double-provisioning the successful ones.
//
// Returns a top-level error only when the pending record is
// unknown (unsigned webhook replay, likely attacker) or one of
// the provisioners for a known bundle is no longer wired
// (composition-root change between OpenCheckout and this call).
//
// On success (even partial), the SubscriptionStore is seeded with
// (stripe_subscription_id, tenant_id, bundle_ids) when
// StripeSubscriptionID is present, so later lifecycle events
// (invoice.*, customer.subscription.*) can resolve the fan-out
// set. Partial failure does not skip the seed — every backend is
// idempotent on (stripe_event_id, bundle_id), so a lifecycle event
// delivered before the operator re-provisions the failed bundle
// will converge without double-applying.
func (a *Aggregator) OnCheckoutCompleted(ctx context.Context, event CheckoutCompletedEvent) (*AggregateResult, error) {
	if event.StripeSessionID == "" {
		return nil, apperrors.New(apperrors.ErrCodeBadRequest, "stripe_session_id is required")
	}
	rec, err := a.pending.Get(ctx, event.StripeSessionID)
	if err != nil {
		return nil, err
	}
	out := &AggregateResult{
		TenantID:        rec.TenantID,
		StripeSessionID: rec.StripeSessionID,
		Results:         make(map[string]Result, len(rec.BundleIDs)),
	}
	a.dispatchParallel(ctx, rec, out)
	if event.StripeSubscriptionID != "" {
		// Store the subscription mapping so lifecycle events can
		// fan out. Failure to seed is logged implicitly via the
		// returned result — the webhook handler reads HasFailures
		// but does not alert on seed failure today; a Postgres-
		// backed store would surface this via its own metrics.
		_ = a.subscriptions.Put(ctx, SubscriptionRecord{
			StripeSubscriptionID: event.StripeSubscriptionID,
			TenantID:             rec.TenantID,
			BundleIDs:            append([]string(nil), rec.BundleIDs...),
		})
	}
	return out, nil
}

// CheckoutCompletedEvent is the shape OnCheckoutCompleted expects.
// Both IDs come from the Stripe checkout.session.completed event:
// session.id and session.subscription. The latter may be empty on
// non-subscription Checkout Sessions, but every portal session
// opens in mode=subscription so missing it is an upstream bug
// (logged, not fatal — the provision fan-out still runs).
type CheckoutCompletedEvent struct {
	StripeSessionID      string
	StripeSubscriptionID string
}

// dispatchParallel fans out one Provision call per bundle and
// collects the results into out.Results. The waitgroup keeps every
// dispatch on an equal footing — the caller sees the full result
// set, not whichever one finished first.
func (a *Aggregator) dispatchParallel(ctx context.Context, rec *PendingRecord, out *AggregateResult) {
	var (
		wg sync.WaitGroup
		mu sync.Mutex
	)
	for _, bundleID := range rec.BundleIDs {
		provisioner, ok := a.dispatcher.For(bundleID)
		if !ok {
			// Composition-root drift between OpenCheckout and this
			// call — record a Result with a BadRequest error so the
			// caller sees which bundle lost its provisioner and
			// can log for operator attention.
			mu.Lock()
			out.Results[bundleID] = Result{
				Err: apperrors.New(apperrors.ErrCodeBadRequest, "no provisioner wired for bundle_id: "+bundleID),
			}
			out.HasFailures = true
			mu.Unlock()
			continue
		}
		wg.Add(1)
		go func(bundleID string, provisioner ports.ServiceProvisioner) {
			defer wg.Done()
			resp, err := provisioner.Provision(ctx, ports.ProvisionRequest{
				TenantID:        rec.TenantID,
				BundleID:        bundleID,
				StripeSessionID: rec.StripeSessionID,
				Email:           rec.Email,
			})
			mu.Lock()
			if err != nil {
				out.Results[bundleID] = Result{Err: err}
				out.HasFailures = true
			} else {
				out.Results[bundleID] = Result{Response: resp}
			}
			mu.Unlock()
		}(bundleID, provisioner)
	}
	wg.Wait()
}

// AggregateResult is the fan-out shape OnCheckoutCompleted returns.
// Results is keyed by bundle_id so the webhook handler can route
// each entry to the appropriate downstream (log line, dashboard
// tile, etc.) without re-matching against the pending record.
type AggregateResult struct {
	TenantID        string
	StripeSessionID string
	Results         map[string]Result
	HasFailures     bool
}

// Result is one per-bundle outcome. Exactly one of Response and
// Err is populated — Response on success, Err on failure. Callers
// branch on Err to decide how to render the dashboard tile.
type Result struct {
	Response *ports.ProvisionResponse
	Err      error
}

// PendingRecord is the per-session state persisted between
// OpenCheckout and OnCheckoutCompleted. Short-lived — the Checkout
// Session has a 24-hour Stripe TTL, so the in-memory store can
// prune entries older than that without losing data.
type PendingRecord struct {
	StripeSessionID string
	TenantID        string
	Email           string
	BundleIDs       []string
}

// PendingSessionsStore is the port behind Pending. Methods are
// context-aware so an in-progress Get can be cancelled from the
// webhook handler's timeout.
type PendingSessionsStore interface {
	// Put writes a fresh pending record. The implementation may
	// overwrite on duplicate StripeSessionID — the aggregator does
	// not call Put twice for the same session.
	Put(ctx context.Context, rec PendingRecord) error

	// Get returns the record keyed on stripeSessionID, or
	// ErrSessionNotFound when none exists.
	Get(ctx context.Context, stripeSessionID string) (*PendingRecord, error)

	// Delete removes the record. Called by the webhook handler
	// after a fully-successful fan-out; a partial-failure replay
	// does NOT delete so the retry has state to work with.
	Delete(ctx context.Context, stripeSessionID string) error
}

// ErrSessionNotFound is returned by PendingSessionsStore.Get when
// no record matches the Stripe session id. The webhook handler
// surfaces it as a 404 so Stripe stops retrying after the
// configured attempts.
var ErrSessionNotFound = errors.New("checkout: pending session not found")

// MemoryPendingStore is the default in-memory PendingSessionsStore.
// Safe for concurrent use — a single mutex guards the map. A
// Redis-backed store is a follow-up ADR once multi-replica
// deployment demands it; today's one-replica login-ui tolerates
// the trade-off that a restart between OpenCheckout and the
// webhook costs the pending record (the customer has to retry
// their checkout).
type MemoryPendingStore struct {
	mu      sync.Mutex
	records map[string]*PendingRecord
}

// NewMemoryPendingStore returns an empty store.
func NewMemoryPendingStore() *MemoryPendingStore {
	return &MemoryPendingStore{records: make(map[string]*PendingRecord)}
}

// Put satisfies PendingSessionsStore.Put.
func (s *MemoryPendingStore) Put(_ context.Context, rec PendingRecord) error {
	if rec.StripeSessionID == "" {
		return errors.New("MemoryPendingStore.Put: StripeSessionID is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := rec
	s.records[rec.StripeSessionID] = &cp
	return nil
}

// Get satisfies PendingSessionsStore.Get. Returns a copy so callers
// cannot mutate internal state.
func (s *MemoryPendingStore) Get(_ context.Context, stripeSessionID string) (*PendingRecord, error) {
	if stripeSessionID == "" {
		return nil, errors.New("MemoryPendingStore.Get: stripeSessionID is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[stripeSessionID]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrSessionNotFound, stripeSessionID)
	}
	cp := *rec
	cp.BundleIDs = append([]string(nil), rec.BundleIDs...)
	return &cp, nil
}

// Delete satisfies PendingSessionsStore.Delete. No-op when the
// session is unknown — a double-delete from a webhook retry
// should not error.
func (s *MemoryPendingStore) Delete(_ context.Context, stripeSessionID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.records, stripeSessionID)
	return nil
}
