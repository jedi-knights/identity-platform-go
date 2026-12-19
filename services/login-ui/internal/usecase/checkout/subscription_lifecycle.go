// subscription_lifecycle.go hosts the ADR-0033 §4 lifecycle-event
// fan-out side of the aggregator: the SubscriptionStore port, its
// in-memory implementation, the OnSubscriptionLifecycle method, and
// the lifecycle-event Result shape.
//
// Flow:
//
//  1. OnCheckoutCompleted (aggregator.go) fans out to provisioners
//     and, on success, seeds the SubscriptionStore with
//     (stripe_subscription_id → tenant_id + bundle_ids).
//
//  2. The webhook handler delivers an invoice.* or
//     customer.subscription.* event; OnSubscriptionLifecycle reads
//     the store by stripe_subscription_id, finds the affected
//     bundles, and fans out one SubscriptionEventForwarder.Dispatch
//     call per bundle in parallel. Partial failures land in the
//     returned result exactly like OnCheckoutCompleted — the caller
//     inspects HasFailures and decides whether Stripe should retry.
//
// Idempotency is the backend's responsibility: Stripe event ids
// are stable per delivery, and each backend keys on
// (stripe_event_id, bundle_id). So a retry converges rather than
// double-applying.
package checkout

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/jedi-knights/go-platform/apperrors"

	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/ports"
)

// SubscriptionRecord is the per-tenant subscription state the
// aggregator maintains to join Stripe lifecycle events back to the
// bundles the customer bought. One row per Stripe subscription;
// multiple bundles share one row (one subscription, N line items).
type SubscriptionRecord struct {
	StripeSubscriptionID string
	TenantID             string
	BundleIDs            []string
}

// ErrSubscriptionNotFound is returned by SubscriptionStore.Get when
// the subscription id is unknown. The webhook handler surfaces it
// as a 404 so Stripe stops retrying after the configured attempts
// — an unknown subscription is almost always a replay for a
// tenant that has been purged.
var ErrSubscriptionNotFound = errors.New("checkout: subscription not found")

// SubscriptionStore is the port backing the aggregator's tenant ↔
// Stripe-subscription join. Methods are context-aware so an in-
// progress Get can be cancelled from the webhook handler's
// timeout.
type SubscriptionStore interface {
	// Put writes or overwrites the record keyed on
	// StripeSubscriptionID. Called by OnCheckoutCompleted after a
	// fully-successful provision fan-out.
	Put(ctx context.Context, rec SubscriptionRecord) error

	// Get returns the record for the given subscription id, or
	// ErrSubscriptionNotFound when none exists.
	Get(ctx context.Context, stripeSubscriptionID string) (*SubscriptionRecord, error)
}

// MemorySubscriptionStore is the default in-memory SubscriptionStore.
// Safe for concurrent use — a single mutex guards the map. A
// Postgres-backed store is a follow-up when multi-replica
// deployment demands it.
type MemorySubscriptionStore struct {
	mu      sync.Mutex
	records map[string]*SubscriptionRecord
}

// NewMemorySubscriptionStore returns an empty store.
func NewMemorySubscriptionStore() *MemorySubscriptionStore {
	return &MemorySubscriptionStore{records: make(map[string]*SubscriptionRecord)}
}

// Put satisfies SubscriptionStore.Put.
func (s *MemorySubscriptionStore) Put(_ context.Context, rec SubscriptionRecord) error {
	if rec.StripeSubscriptionID == "" {
		return errors.New("MemorySubscriptionStore.Put: StripeSubscriptionID is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := rec
	cp.BundleIDs = append([]string(nil), rec.BundleIDs...)
	s.records[rec.StripeSubscriptionID] = &cp
	return nil
}

// Get satisfies SubscriptionStore.Get. Returns a copy so callers
// cannot mutate internal state.
func (s *MemorySubscriptionStore) Get(_ context.Context, stripeSubscriptionID string) (*SubscriptionRecord, error) {
	if stripeSubscriptionID == "" {
		return nil, errors.New("MemorySubscriptionStore.Get: stripeSubscriptionID is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[stripeSubscriptionID]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrSubscriptionNotFound, stripeSubscriptionID)
	}
	cp := *rec
	cp.BundleIDs = append([]string(nil), rec.BundleIDs...)
	return &cp, nil
}

// LifecycleEvent is the aggregator's input shape for a Stripe
// invoice.* or customer.subscription.* event. The webhook handler
// translates the raw Stripe event into this shape — the aggregator
// stays independent of stripe-go's object types.
type LifecycleEvent struct {
	// StripeEventID + StripeEventType carry the envelope; passed
	// through to every forwarder so each backend can log + idempotency-
	// key on the stable event id.
	StripeEventID   string
	StripeEventType string

	// StripeSubscriptionID is the lookup key. Required.
	StripeSubscriptionID string

	// StripeInvoiceID is populated on invoice.* events. Empty on
	// customer.subscription.* events.
	StripeInvoiceID string

	// SubscriptionStatus is the subscription's status at event time
	// ("active", "past_due", "canceled", "unpaid", etc.). Required
	// — every backend's grace/402 logic branches on it.
	SubscriptionStatus string
}

// LifecycleResult is the aggregator's return shape, mirroring
// AggregateResult but for the lifecycle-event fan-out.
type LifecycleResult struct {
	TenantID             string
	StripeSubscriptionID string
	StripeEventID        string
	Results              map[string]LifecycleBundleResult
	HasFailures          bool
}

// LifecycleBundleResult is one per-bundle outcome. Err is nil on
// success; forwarders return nothing on success beyond the fact
// that the call completed.
type LifecycleBundleResult struct {
	Err error
}

// OnSubscriptionLifecycle is the webhook-driven side of the
// lifecycle fan-out. Loads the subscription record by
// stripe_subscription_id, dispatches one forwarder call per bundle
// in parallel, and returns the per-bundle result map.
//
// Partial failure semantics match OnCheckoutCompleted: every
// bundle's result lands in Results; failures surface on Err; the
// caller inspects HasFailures and decides whether to let Stripe
// retry (today the webhook handler returns 200 regardless because
// every forwarder is idempotent).
//
// Returns a top-level error only when the record is unknown
// (ErrSubscriptionNotFound) or inputs are invalid at the wire
// boundary.
func (a *Aggregator) OnSubscriptionLifecycle(ctx context.Context, event LifecycleEvent) (*LifecycleResult, error) {
	if err := validateLifecycleEvent(event); err != nil {
		return nil, err
	}
	rec, err := a.subscriptions.Get(ctx, event.StripeSubscriptionID)
	if err != nil {
		return nil, err
	}
	out := &LifecycleResult{
		TenantID:             rec.TenantID,
		StripeSubscriptionID: rec.StripeSubscriptionID,
		StripeEventID:        event.StripeEventID,
		Results:              make(map[string]LifecycleBundleResult, len(rec.BundleIDs)),
	}
	a.dispatchLifecycleParallel(ctx, rec, event, out)
	return out, nil
}

// dispatchLifecycleParallel fans out one Dispatch call per bundle
// and collects results into out.Results. Mirrors the pattern in
// aggregator.dispatchParallel so the two fan-out sites look alike
// for operators comparing logs.
func (a *Aggregator) dispatchLifecycleParallel(
	ctx context.Context,
	rec *SubscriptionRecord,
	event LifecycleEvent,
	out *LifecycleResult,
) {
	var (
		wg sync.WaitGroup
		mu sync.Mutex
	)
	for _, bundleID := range rec.BundleIDs {
		forwarder, ok := a.forwarders.For(bundleID)
		if !ok {
			mu.Lock()
			out.Results[bundleID] = LifecycleBundleResult{
				Err: apperrors.New(apperrors.ErrCodeBadRequest, "no forwarder wired for bundle_id: "+bundleID),
			}
			out.HasFailures = true
			mu.Unlock()
			continue
		}
		wg.Add(1)
		go func(bundleID string, forwarder ports.SubscriptionEventForwarder) {
			defer wg.Done()
			err := forwarder.Dispatch(ctx, ports.SubscriptionEvent{
				TenantID:             rec.TenantID,
				BundleID:             bundleID,
				StripeEventID:        event.StripeEventID,
				StripeEventType:      event.StripeEventType,
				StripeSubscriptionID: event.StripeSubscriptionID,
				StripeInvoiceID:      event.StripeInvoiceID,
				SubscriptionStatus:   event.SubscriptionStatus,
			})
			mu.Lock()
			out.Results[bundleID] = LifecycleBundleResult{Err: err}
			if err != nil {
				out.HasFailures = true
			}
			mu.Unlock()
		}(bundleID, forwarder)
	}
	wg.Wait()
}

// validateLifecycleEvent enforces the wire-boundary invariants
// OnSubscriptionLifecycle depends on.
func validateLifecycleEvent(event LifecycleEvent) error {
	if event.StripeEventID == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "stripe_event_id is required")
	}
	if event.StripeEventType == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "stripe_event_type is required")
	}
	if event.StripeSubscriptionID == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "stripe_subscription_id is required")
	}
	return nil
}
