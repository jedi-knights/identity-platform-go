// Package stripecheckout is the real Stripe-backed implementation
// of ports.StripeSubscriptionOwner introduced in ADR-0033 §3 and
// used by the checkout aggregator (ADR-0033 §4 / PR #306).
//
// Scope: open a Stripe Checkout Session in mode=subscription with
// one line item per selected bundle. Mutating line items (plan
// changes in ADR-0033 Phase 3) stays a follow-up — the port
// surface is deliberately narrow.
//
// Security posture:
//
//   - The Stripe secret key is a bearer credential; the composition
//     root wires it from STRIPE_SECRET_KEY and the SubscriptionOwner
//     never logs it.
//   - Idempotency key is deterministic — same (tenant_id, sorted
//     bundles, success_url, cancel_url) tuple produces the same
//     key, so a login-ui retry after a lost response converges on
//     Stripe's existing session rather than opening a second.
//   - The Session's client_reference_id carries the tenant_id so
//     the aggregator's OnCheckoutCompleted path can join back to
//     the pending record without a Stripe metadata lookup.
//
// Testing:
//
// stripe-go's client takes a *stripe.Backends pair. In tests pass
// one pointing at an httptest.Server; in production use the default
// stripe.NewClient(key) which targets api.stripe.com. See
// owner_test.go for the full fake-backend recipe.
package stripecheckout

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/stripe/stripe-go/v83"

	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/ports"
)

// Compile-time check: SubscriptionOwner satisfies the port.
var _ ports.StripeSubscriptionOwner = (*SubscriptionOwner)(nil)

// SubscriptionOwner opens Stripe Checkout Sessions. Zero value is
// not useful; construct via New.
//
// Uses the modern stripe.Client (not the deprecated client.API).
// The migration guide at
// https://github.com/stripe/stripe-go/wiki/Migration-guide-for-Stripe-Client
// requires stripe.NewClient + context-aware service calls — the
// deprecated client.API accessors do not take a ctx.
type SubscriptionOwner struct {
	client *stripe.Client
}

// Option configures a SubscriptionOwner at construction time.
type Option func(*options)

type options struct {
	backends *stripe.Backends
}

// WithBackends overrides the stripe-go Backends pair. Used in tests
// to point at an httptest.Server; production leaves this unset,
// which targets api.stripe.com. See
// [stripe.NewBackendsWithConfig] for building a Backends against
// a custom URL.
func WithBackends(b *stripe.Backends) Option {
	return func(o *options) { o.backends = b }
}

// New constructs a SubscriptionOwner wired to the given Stripe
// secret key. An empty secretKey panics — the composition root
// must guarantee the key is present before constructing the
// adapter, so a mis-configured deployment fails at startup rather
// than at the first checkout.
func New(secretKey string, opts ...Option) *SubscriptionOwner {
	if secretKey == "" {
		panic("stripecheckout: secretKey is required")
	}
	o := options{}
	for _, opt := range opts {
		opt(&o)
	}
	var clientOpts []stripe.ClientOption
	if o.backends != nil {
		clientOpts = append(clientOpts, stripe.WithBackends(o.backends))
	}
	return &SubscriptionOwner{client: stripe.NewClient(secretKey, clientOpts...)}
}

// OpenSession satisfies ports.StripeSubscriptionOwner.OpenSession.
// Validates inputs, composes the Checkout Session parameters,
// stamps a deterministic Idempotency-Key, and returns the session
// id + hosted Checkout URL for the handler to redirect the user
// to.
func (o *SubscriptionOwner) OpenSession(ctx context.Context, req ports.OpenStripeSessionRequest) (*ports.StripeSession, error) {
	if err := validate(req); err != nil {
		return nil, err
	}
	params := buildSessionParams(req)
	params.SetIdempotencyKey(idempotencyKey(req))
	params.Context = ctx
	session, err := o.client.V1CheckoutSessions.Create(ctx, params)
	if err != nil {
		return nil, fmt.Errorf("stripecheckout: create session: %w", err)
	}
	if session == nil || session.ID == "" || session.URL == "" {
		return nil, errors.New("stripecheckout: stripe returned empty session id or URL")
	}
	return &ports.StripeSession{ID: session.ID, URL: session.URL}, nil
}

// buildSessionParams composes the Checkout Session body the Stripe
// API expects. Extracted so OpenSession stays under the gocyclo
// cap and so the params shape can be unit-tested in isolation.
func buildSessionParams(req ports.OpenStripeSessionRequest) *stripe.CheckoutSessionCreateParams {
	lineItems := make([]*stripe.CheckoutSessionCreateLineItemParams, 0, len(req.LineItems))
	for _, li := range req.LineItems {
		lineItems = append(lineItems, &stripe.CheckoutSessionCreateLineItemParams{
			Price:    stripe.String(li.PriceID),
			Quantity: stripe.Int64(li.Quantity),
		})
	}
	return &stripe.CheckoutSessionCreateParams{
		Mode:              stripe.String(string(stripe.CheckoutSessionModeSubscription)),
		CustomerEmail:     stripe.String(req.Email),
		ClientReferenceID: stripe.String(req.TenantID),
		LineItems:         lineItems,
		SuccessURL:        stripe.String(req.SuccessURL),
		CancelURL:         stripe.String(req.CancelURL),
	}
}

// idempotencyKey derives a deterministic Stripe idempotency key
// from the request's load-bearing inputs. Tenant + sorted bundle
// set + redirect URLs uniquely identify one checkout attempt; any
// retry with the same inputs reuses Stripe's existing session
// (Stripe stores the idempotent response for 24 hours, matching
// the Checkout Session TTL).
//
// SHA-256 keeps the key under Stripe's 255-char idempotency-key
// limit while preserving collision resistance. Empty prefix lets
// operators distinguish portal-generated keys from other callers.
func idempotencyKey(req ports.OpenStripeSessionRequest) string {
	bundles := make([]string, 0, len(req.LineItems))
	for _, li := range req.LineItems {
		bundles = append(bundles, li.BundleID+"@"+li.PriceID)
	}
	sort.Strings(bundles)
	h := sha256.New()
	// Separator bytes are non-URL/non-identifier so no collision
	// between fields even if a tenant_id happens to contain a pipe.
	_, _ = h.Write([]byte(req.TenantID))
	_, _ = h.Write([]byte{0x1E}) // record separator
	_, _ = h.Write([]byte(strings.Join(bundles, "|")))
	_, _ = h.Write([]byte{0x1E})
	_, _ = h.Write([]byte(req.SuccessURL))
	_, _ = h.Write([]byte{0x1E})
	_, _ = h.Write([]byte(req.CancelURL))
	return "portal-" + hex.EncodeToString(h.Sum(nil))
}

// validate enforces wire-boundary invariants. The aggregator
// already validates its own inputs (see
// usecase/checkout/aggregator.go); the duplication here keeps the
// adapter honest when invoked directly (future test harness or
// operator CLI) and matches the ADR-0001 rule that every adapter
// is independently usable.
func validate(req ports.OpenStripeSessionRequest) error {
	if err := validateScalars(req); err != nil {
		return err
	}
	return validateLineItems(req.LineItems)
}

// validateScalars checks the non-slice fields. Extracted so validate
// stays under the gocyclo cap.
func validateScalars(req ports.OpenStripeSessionRequest) error {
	if req.TenantID == "" {
		return errors.New("stripecheckout: tenant_id is required")
	}
	if req.Email == "" {
		return errors.New("stripecheckout: email is required")
	}
	if req.SuccessURL == "" {
		return errors.New("stripecheckout: success_url is required")
	}
	if req.CancelURL == "" {
		return errors.New("stripecheckout: cancel_url is required")
	}
	return nil
}

// validateLineItems checks the per-item invariants plus the
// not-empty requirement.
func validateLineItems(items []ports.StripeLineItem) error {
	if len(items) == 0 {
		return errors.New("stripecheckout: line_items is required")
	}
	for i, li := range items {
		if li.PriceID == "" {
			return fmt.Errorf("stripecheckout: line_items[%d].price_id is required", i)
		}
		if li.Quantity <= 0 {
			return fmt.Errorf("stripecheckout: line_items[%d].quantity must be > 0", i)
		}
	}
	return nil
}
