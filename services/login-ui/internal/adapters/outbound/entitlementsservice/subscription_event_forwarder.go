// subscription_event_forwarder.go satisfies the ADR-0033 §4
// SubscriptionEventForwarder port against entitlements-service for
// the OAuth / MCP bundle families. Follows the same "one adapter,
// two ports" pattern cutlineservice and holocronservice use.
//
// Translation rules into the ActivatePlan surface:
//
//   - invoice.payment_failed / customer.subscription.updated with
//     SubscriptionStatus=past_due|unpaid|canceled — mark the
//     account_plan inactive via the backend's dedicated endpoint
//     (not yet available; this forwarder logs + returns nil until
//     entitlements-service grows a plan-lifecycle endpoint per the
//     next slice).
//   - invoice.paid / customer.subscription.updated with
//     SubscriptionStatus=active — no-op (the plan is already active
//     from the checkout.session.completed fan-out).
//
// Until that endpoint lands, this forwarder is deliberately
// side-effect-free; the aggregator's log stream carries the fact
// that an event for an OAuth / MCP bundle arrived, and operators
// read the log while the entitlements-side consumer is built.
package entitlementsservice

import (
	"context"

	"github.com/jedi-knights/go-platform/apperrors"

	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/ports"
)

// Compile-time check: the bridge satisfies the forwarder port.
var _ ports.SubscriptionEventForwarder = (*ServiceProvisionerBridge)(nil)

// Dispatch satisfies ports.SubscriptionEventForwarder.Dispatch.
// Validates the wire-boundary invariants and returns nil — the
// entitlements-side consumer endpoint is not yet implemented, so
// the current contract is "accept and no-op." Composition root
// still registers this forwarder so the aggregator's fan-out loop
// sees a non-nil forwarder for every priced bundle; a later slice
// swaps the body for the real HTTP call without touching the
// composition root.
func (b *ServiceProvisionerBridge) Dispatch(_ context.Context, event ports.SubscriptionEvent) error {
	if err := validateSubscriptionEvent(event); err != nil {
		return err
	}
	return nil
}

// validateSubscriptionEvent enforces the same wire-boundary
// invariants the sibling forwarders enforce so operator logs stay
// consistent across the fan-out.
func validateSubscriptionEvent(event ports.SubscriptionEvent) error {
	if event.TenantID == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "tenant_id is required")
	}
	if event.BundleID == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "bundle_id is required")
	}
	if event.StripeEventID == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "stripe_event_id is required")
	}
	if event.StripeEventType == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "stripe_event_type is required")
	}
	return nil
}
