package application

import (
	"context"
	"crypto/rsa"
	"fmt"

	"github.com/jedi-knights/go-platform/apperrors"
	"github.com/jedi-knights/go-platform/audit"
)

// LagoSubscriptionEvent is the application-layer shape the Lago
// webhook HTTP adapter decodes its payloads into. Kept decoupled
// from Lago's wire format so a future change to webhook schema does
// not ripple into this file — the adapter is the translation layer.
//
// EventID is Lago's unique event id (webhook body's event.lago_id).
// Carried through for audit provenance and future idempotency work;
// not used for deduplication at this layer. Replay safety comes from
// the UPDATE being idempotent at the row level.
//
// ExternalSubscriptionID is the value the entitlements-service
// stamped as Lago's external_id when UpsertSubscription ran — i.e.
// account_plans.id. The webhook uses this (not the lago-side id) so
// the lookup goes through a column we already index.
//
// NewLagoStatus is the lifecycle value the event implies: "active",
// "trialing", "past_due", or "canceled". The adapter does the event-
// type → status mapping; this layer only validates the shape of what
// the adapter decided.
type LagoSubscriptionEvent struct {
	EventID                string
	ExternalSubscriptionID string
	NewLagoStatus          string
}

// WithLagoWebhookPublicKey records the RSA public key the HTTP
// adapter uses to verify RS256 JWT signatures on inbound Lago
// webhook calls. Lago signs each webhook with its organization-
// scoped private key (available at /api/v1/webhooks/public_key on
// the Lago API); the container fetches that key at startup and
// installs it here. Nil is valid and means "unwired" — the handler
// fails closed with 503 rather than accepting unsigned traffic.
func (s *AccountService) WithLagoWebhookPublicKey(pub *rsa.PublicKey) *AccountService {
	s.lagoWebhookPublicKey = pub
	return s
}

// LagoWebhookPublicKey returns the configured verification key, or
// nil when unwired. Exposed on the service so the HTTP adapter can
// run the signature check without a second dependency on config.
func (s *AccountService) LagoWebhookPublicKey() *rsa.PublicKey {
	return s.lagoWebhookPublicKey
}

// ApplyLagoSubscriptionEventResult carries the outcome of a webhook
// apply. Found=false signals the external_subscription_id points at a
// row the local DB does not know about — a common state during
// backfills where Lago has a customer that entitlements-service has
// not yet activated. The HTTP adapter maps Found=false to a 200 OK
// so Lago does not retry.
type ApplyLagoSubscriptionEventResult struct {
	Found     bool
	AccountID string
}

// validLagoStatuses mirrors the account_plans.lago_status CHECK
// constraint in migration 000009. Kept in sync by convention — the
// test suite exercises the full set, so any drift between the
// constraint and this list surfaces as a fail-closed bad-request.
var validLagoStatuses = map[string]struct{}{
	"active":   {},
	"trialing": {},
	"past_due": {},
	"canceled": {},
}

// ApplyLagoSubscriptionEvent flips an account_plans row's
// lago_status to match what Lago has just told us via webhook. One
// UPDATE, one audit event on success — the row-level write is
// idempotent, so Lago's "at-least-once" retry policy is safe.
//
// Validation is defensive: the adapter should already reject empty
// fields and unknown statuses at HTTP parse time, but the invariant
// lives here too so an in-process caller cannot smuggle a bad shape
// past the DB CHECK.
func (s *AccountService) ApplyLagoSubscriptionEvent(ctx context.Context, evt LagoSubscriptionEvent) (*ApplyLagoSubscriptionEventResult, error) {
	if err := validateLagoEvent(evt); err != nil {
		return nil, err
	}
	if s.plans == nil {
		return nil, apperrors.New(apperrors.ErrCodeInternal,
			"lago webhook received but plan repository not wired")
	}

	accountID, err := s.plans.UpdateLagoStatusBySubscriptionID(ctx, evt.ExternalSubscriptionID, evt.NewLagoStatus)
	if err != nil {
		return nil, fmt.Errorf("apply lago subscription event: %w", err)
	}
	if accountID == "" {
		return &ApplyLagoSubscriptionEventResult{Found: false}, nil
	}

	if err := s.emitLagoSubscriptionEventApplied(ctx, evt, accountID); err != nil {
		return nil, err
	}
	return &ApplyLagoSubscriptionEventResult{Found: true, AccountID: accountID}, nil
}

// validateLagoEvent asserts the event shape independently of the
// adapter that produced it. EventID is optional — Lago's webhook
// envelope does not put a dedicated event id at the top level (the
// per-object lago_id carries identity instead), and the caller
// cannot synthesise one that would be meaningful downstream. The
// two load-bearing fields (ExternalSubscriptionID, NewLagoStatus)
// stay required so a buggy caller cannot smuggle an empty value
// past the DB CHECK.
func validateLagoEvent(evt LagoSubscriptionEvent) error {
	if evt.ExternalSubscriptionID == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "external subscription id is required")
	}
	if evt.NewLagoStatus == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "lago status is required")
	}
	if _, ok := validLagoStatuses[evt.NewLagoStatus]; !ok {
		return apperrors.New(apperrors.ErrCodeBadRequest, "unknown lago status: "+evt.NewLagoStatus)
	}
	return nil
}

// emitLagoSubscriptionEventApplied records the webhook apply on the
// audit stream. Attrs carry the event id so operators can trace a
// specific Lago event back to the row it mutated.
func (s *AccountService) emitLagoSubscriptionEventApplied(ctx context.Context, evt LagoSubscriptionEvent, accountID string) error {
	subject := accountID
	if subject == "" {
		subject = evt.ExternalSubscriptionID
	}
	if err := s.emitter.Emit(ctx, audit.Event{
		EventType:      "lago_subscription_event_applied",
		Service:        s.service,
		ActorType:      audit.ActorTypeService,
		ActorID:        "lago",
		SubjectID:      subject,
		Resource:       "endpoint:webhooks.lago",
		ResourceKind:   audit.ResourceKindEndpoint,
		ResourceID:     "webhooks.lago",
		ResourceParent: s.service,
		ResourcePath:   s.service + "/endpoint/webhooks.lago",
		Action:         "apply_subscription_event",
		Decision:       audit.DecisionAllow,
		Attrs: map[string]any{
			"event_id":                 evt.EventID,
			"external_subscription_id": evt.ExternalSubscriptionID,
			"lago_status":              evt.NewLagoStatus,
		},
	}); err != nil {
		return fmt.Errorf("audit emit (lago_subscription_event_applied): %w", err)
	}
	return nil
}
