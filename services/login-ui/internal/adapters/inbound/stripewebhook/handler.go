// Package stripewebhook is the login-ui inbound adapter for Stripe
// webhook deliveries (ADR-0033 §4). It is the unified listener the
// portal commits to — one endpoint, signature-verified, routing
// every Stripe event type to the right handler.
//
// Scope for this first delivery:
//
//   - Verify the Stripe-Signature header via stripe-go's
//     webhook.ConstructEventWithTolerance (default 5-minute
//     tolerance; 400 on any failure so Stripe retries only when the
//     payload or secret is genuinely wrong).
//   - Route checkout.session.completed to the checkout aggregator's
//     OnCheckoutCompleted path (drives the per-backend fan-out).
//   - Log every other event type and return 200 so Stripe does not
//     retry — forwarding invoice.* / customer.subscription.* to each
//     backend's /internal/subscription_event is a follow-up PR per
//     ADR-0033 §4's second half (requires the
//     SubscriptionEventDispatcher port, deferred).
//
// Not in scope:
//
//   - invoice.* / customer.subscription.* forwarding.
//   - Replay dedup. Stripe's own at-least-once contract is
//     backstopped by the aggregator's idempotent per-backend
//     provisioner calls (every Provision is keyed on the stable
//     (tenant_id, bundle_id, stripe_session_id) triple), so a
//     second delivery of the same checkout.session.completed
//     converges on the existing per-backend rows.
package stripewebhook

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/jedi-knights/go-logging/pkg/logging"
	"github.com/stripe/stripe-go/v83"
	"github.com/stripe/stripe-go/v83/webhook"

	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/usecase/checkout"
)

// SignatureHeader is the request header Stripe uses to deliver
// signature(s). Exported so callers / tests / logs can refer to the
// canonical spelling.
const SignatureHeader = "Stripe-Signature"

// DefaultMaxBodyBytes caps the body read to a conservative ceiling.
// Stripe webhook payloads are typically a few KB; a 1 MiB cap is
// well above any realistic shape and defends against a malicious or
// malformed caller trying to stall the goroutine. Overridable via
// WithMaxBodyBytes.
const DefaultMaxBodyBytes int64 = 1 << 20 // 1 MiB

// DefaultTolerance matches stripe-go's default — rejects signatures
// with timestamps older than 5 minutes. Overridable via
// WithTolerance.
const DefaultTolerance = 5 * time.Minute

// CheckoutCompleter is the inbound port the webhook calls when a
// checkout.session.completed event arrives. The aggregator in
// usecase/checkout satisfies this at composition time; the test
// harness uses a fake.
//
// The aggregator's OnCheckoutCompleted returns a per-bundle result
// map. The webhook handler logs the aggregated outcome but does not
// propagate partial failures to Stripe (Stripe retries 5xx; since
// every provisioner is idempotent we'd rather Stripe not retry the
// whole event just because one backend was briefly unreachable —
// the per-backend retry loop is a separate concern).
type CheckoutCompleter interface {
	OnCheckoutCompleted(ctx context.Context, event checkout.CheckoutCompletedEvent) (*checkout.AggregateResult, error)
}

// LifecycleHandler is the inbound port the webhook calls for
// invoice.* and customer.subscription.* events. The aggregator's
// OnSubscriptionLifecycle satisfies it at composition time. Split
// from CheckoutCompleter so test doubles can stub one shape without
// re-implementing both.
type LifecycleHandler interface {
	OnSubscriptionLifecycle(ctx context.Context, event checkout.LifecycleEvent) (*checkout.LifecycleResult, error)
}

// Config carries the handler's required dependencies. Every field
// is required; constructor panics on nil / empty so composition-
// root failure surfaces at startup.
type Config struct {
	// SigningSecret is the whsec_... value from the Stripe
	// dashboard. Empty panics at New.
	SigningSecret string

	// Completer is the aggregator's inbound surface for
	// checkout.session.completed.
	Completer CheckoutCompleter

	// Lifecycle is the aggregator's inbound surface for invoice.*
	// and customer.subscription.* events. Required at construction
	// so the handler can fan out lifecycle events without a second
	// setter.
	Lifecycle LifecycleHandler

	// Logger receives one structured record per request so
	// operators can diagnose rejections without exposing reason
	// detail to the caller.
	Logger logging.Logger
}

// Option configures a Handler at construction time.
type Option func(*options)

type options struct {
	maxBodyBytes int64
	tolerance    time.Duration
}

// WithMaxBodyBytes overrides DefaultMaxBodyBytes.
func WithMaxBodyBytes(n int64) Option {
	return func(o *options) { o.maxBodyBytes = n }
}

// WithTolerance overrides DefaultTolerance. A test that wants to
// drive the signature check against a non-current timestamp passes
// a tolerance generous enough to cover the drift — stripe-go
// doesn't expose a clock override, so tolerance is the available
// knob.
func WithTolerance(d time.Duration) Option {
	return func(o *options) { o.tolerance = d }
}

// Handler satisfies http.Handler and verifies every incoming
// Stripe webhook before routing to the appropriate downstream.
type Handler struct {
	signingSecret string
	completer     CheckoutCompleter
	lifecycle     LifecycleHandler
	logger        logging.Logger
	maxBodyBytes  int64
	tolerance     time.Duration
}

// New returns a Handler wired with cfg. Panics on missing
// dependencies so a mis-configured composition root fails at
// startup rather than on the first webhook delivery.
func New(cfg Config, opts ...Option) *Handler {
	if cfg.SigningSecret == "" {
		panic("stripewebhook: SigningSecret is required")
	}
	if cfg.Completer == nil {
		panic("stripewebhook: Completer is required")
	}
	if cfg.Lifecycle == nil {
		panic("stripewebhook: Lifecycle is required")
	}
	if cfg.Logger == nil {
		panic("stripewebhook: Logger is required")
	}
	o := options{maxBodyBytes: DefaultMaxBodyBytes, tolerance: DefaultTolerance}
	for _, opt := range opts {
		opt(&o)
	}
	return &Handler{
		signingSecret: cfg.SigningSecret,
		completer:     cfg.Completer,
		lifecycle:     cfg.Lifecycle,
		logger:        cfg.Logger,
		maxBodyBytes:  o.maxBodyBytes,
		tolerance:     o.tolerance,
	}
}

// ServeHTTP satisfies http.Handler. Status codes:
//
//   - 200 OK on success, and on every known-but-unhandled event
//     type (we acknowledge receipt so Stripe does not retry events
//     we deliberately ignore today).
//   - 400 Bad Request on malformed body / missing signature /
//     invalid signature / unparseable event. Stripe will NOT
//     retry 4xx.
//   - 500 Internal Server Error on handler failure for an event
//     we did try to process. Stripe will retry 5xx with
//     exponential backoff for up to three days.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	payload, err := h.readBody(r)
	if err != nil {
		h.writeError(w, ctx, http.StatusBadRequest, "read body", err)
		return
	}
	sig := r.Header.Get(SignatureHeader)
	if sig == "" {
		h.writeError(w, ctx, http.StatusBadRequest, "missing signature", errMissingSignature)
		return
	}
	event, err := h.verify(payload, sig)
	if err != nil {
		h.writeError(w, ctx, http.StatusBadRequest, "verify signature", err)
		return
	}
	h.dispatch(ctx, w, event)
}

// readBody caps the read to MaxBodyBytes so a malicious or
// malformed caller cannot stall the goroutine on a slow or
// unbounded body.
func (h *Handler) readBody(r *http.Request) ([]byte, error) {
	limited := http.MaxBytesReader(nil, r.Body, h.maxBodyBytes)
	defer func() { _ = r.Body.Close() }()
	return io.ReadAll(limited)
}

// verify runs stripe-go's signature + tolerance check. The
// tolerance is 5 min by default — stripe-go also enforces API
// version compatibility, which we skip via the
// ConstructEventWithOptions path so a Stripe API bump on the
// account side does not reject our events before the Go module
// bump lands.
func (h *Handler) verify(payload []byte, sig string) (stripe.Event, error) {
	return webhook.ConstructEventWithOptions(payload, sig, h.signingSecret, webhook.ConstructEventOptions{
		Tolerance:                h.tolerance,
		IgnoreAPIVersionMismatch: true,
	})
}

// dispatch routes a verified event to the appropriate handler.
// Deliberately conservative — unknown event types land on the
// log-and-200 path because Stripe retries 5xx and would thrash
// the endpoint if we accidentally returned an error for an event
// type we never meant to subscribe to.
func (h *Handler) dispatch(ctx context.Context, w http.ResponseWriter, event stripe.Event) {
	switch event.Type {
	case "checkout.session.completed":
		h.handleCheckoutCompleted(ctx, w, event)
	case "invoice.paid", "invoice.payment_failed", "customer.subscription.updated", "customer.subscription.deleted":
		h.handleSubscriptionLifecycle(ctx, w, event)
	default:
		h.logger.InfoContext(ctx, "stripewebhook: ignoring unrelated event type",
			"event_id", event.ID, "event_type", string(event.Type))
		writeStatus(w, http.StatusOK)
	}
}

// handleCheckoutCompleted parses the Session out of the event
// payload and invokes the aggregator. Logs the aggregated outcome
// but returns 200 regardless of partial failures — the per-backend
// retry story lives in the aggregator / backends (every provisioner
// is idempotent on the ADR-0033 triple), not here.
//
// A 500 on a successfully-parsed event would ask Stripe to retry
// the WHOLE webhook; since every provisioner call is idempotent,
// that would re-fire the fan-out for bundles that already
// succeeded. We'd rather the operator see the partial failure via
// logs / metrics and re-provision the stuck bundle via the admin
// CLI than have Stripe pound the endpoint for days.
func (h *Handler) handleCheckoutCompleted(ctx context.Context, w http.ResponseWriter, event stripe.Event) {
	completed, err := extractCheckoutCompleted(event)
	if err != nil {
		h.writeError(w, ctx, http.StatusBadRequest, "parse session", err)
		return
	}
	result, err := h.completer.OnCheckoutCompleted(ctx, completed)
	if err != nil {
		// Aggregator-level error (unknown session, infrastructure
		// failure) — surface so Stripe retries. Unknown session is
		// genuinely unexpected because we only persist when we
		// opened the session ourselves.
		h.writeError(w, ctx, http.StatusInternalServerError, "aggregator", err)
		return
	}
	h.logger.InfoContext(ctx, "stripewebhook: checkout completed",
		"event_id", event.ID,
		"session_id", completed.StripeSessionID,
		"subscription_id", completed.StripeSubscriptionID,
		"tenant_id", result.TenantID,
		"bundle_count", len(result.Results),
		"has_failures", result.HasFailures,
	)
	writeStatus(w, http.StatusOK)
}

// handleSubscriptionLifecycle translates a Stripe lifecycle event
// into the aggregator's LifecycleEvent shape and dispatches. Mirrors
// handleCheckoutCompleted's posture — 200 regardless of partial
// failures because every forwarder is idempotent on
// (stripe_event_id, bundle_id); a 500 would ask Stripe to retry the
// whole fan-out and re-fire forwarders that already succeeded.
//
// The ONLY top-level error that justifies a 5xx is an unknown
// subscription id (likely a tenant purge — something the operator
// needs to see, but asking Stripe to retry won't fix it). We log +
// 200 on that too so Stripe stops.
func (h *Handler) handleSubscriptionLifecycle(ctx context.Context, w http.ResponseWriter, event stripe.Event) {
	lifecycle, err := extractLifecycleEvent(event)
	if err != nil {
		h.writeError(w, ctx, http.StatusBadRequest, "parse lifecycle", err)
		return
	}
	result, err := h.lifecycle.OnSubscriptionLifecycle(ctx, lifecycle)
	if err != nil {
		h.logger.InfoContext(ctx, "stripewebhook: lifecycle fan-out aborted",
			"event_id", event.ID,
			"event_type", string(event.Type),
			"subscription_id", lifecycle.StripeSubscriptionID,
			"error", err.Error(),
		)
		writeStatus(w, http.StatusOK)
		return
	}
	h.logger.InfoContext(ctx, "stripewebhook: lifecycle fan-out",
		"event_id", event.ID,
		"event_type", string(event.Type),
		"subscription_id", result.StripeSubscriptionID,
		"tenant_id", result.TenantID,
		"bundle_count", len(result.Results),
		"has_failures", result.HasFailures,
	)
	writeStatus(w, http.StatusOK)
}

// extractCheckoutCompleted pulls the Session.ID and Session.Subscription
// out of event.Data.Raw. Stripe-go's EventData declares Raw as
// `json:"object"` — it holds the raw bytes of data.object, not data
// itself.
func extractCheckoutCompleted(event stripe.Event) (checkout.CheckoutCompletedEvent, error) {
	var obj struct {
		ID           string `json:"id"`
		Subscription string `json:"subscription"`
	}
	if err := json.Unmarshal(event.Data.Raw, &obj); err != nil {
		return checkout.CheckoutCompletedEvent{}, fmt.Errorf("decode event.data.object: %w", err)
	}
	if obj.ID == "" {
		return checkout.CheckoutCompletedEvent{}, errors.New("event.data.object.id is empty")
	}
	return checkout.CheckoutCompletedEvent{
		StripeSessionID:      obj.ID,
		StripeSubscriptionID: obj.Subscription,
	}, nil
}

// extractLifecycleEvent translates a Stripe invoice.* or
// customer.subscription.* event into the aggregator's LifecycleEvent
// shape. For invoice.*, the object is an Invoice with `subscription`
// + `status`; for customer.subscription.*, the object is a
// Subscription with `id` + `status`. Both shapes land in the same
// minimal struct.
func extractLifecycleEvent(event stripe.Event) (checkout.LifecycleEvent, error) {
	var obj struct {
		ID           string `json:"id"`           // subscription event: the sub id; invoice event: the invoice id
		Subscription string `json:"subscription"` // present on invoice.*
		Status       string `json:"status"`       // present on both
	}
	if err := json.Unmarshal(event.Data.Raw, &obj); err != nil {
		return checkout.LifecycleEvent{}, fmt.Errorf("decode event.data.object: %w", err)
	}
	lifecycle := checkout.LifecycleEvent{
		StripeEventID:      event.ID,
		StripeEventType:    string(event.Type),
		SubscriptionStatus: obj.Status,
	}
	if obj.Subscription != "" {
		// invoice.* event — object.id is the invoice id, subscription
		// is the subscription id.
		lifecycle.StripeSubscriptionID = obj.Subscription
		lifecycle.StripeInvoiceID = obj.ID
	} else {
		// customer.subscription.* event — object.id IS the sub id.
		lifecycle.StripeSubscriptionID = obj.ID
	}
	if lifecycle.StripeSubscriptionID == "" {
		return checkout.LifecycleEvent{}, errors.New("lifecycle event missing subscription id")
	}
	return lifecycle, nil
}

// errMissingSignature is the sentinel surfaced when the header is
// absent. Separate from stripe-go's own error so the writeError
// path can distinguish our-side-missing from their-side-malformed.
var errMissingSignature = errors.New("missing Stripe-Signature header")

// writeStatus writes a JSON envelope with the given status and the
// canonical stripe-ack body. Separate helper so every 200 path
// (known-but-unhandled types, successful dispatch) returns the
// same shape — Stripe treats any 2xx as "delivered.".
func writeStatus(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`{"received":true}`))
}

// writeError logs with the reason and returns a conservative JSON
// body. Deliberately coarse — the error detail stays server-side
// so a malformed webhook payload doesn't tell the caller which
// field was bad.
func (h *Handler) writeError(w http.ResponseWriter, ctx context.Context, status int, reason string, err error) {
	h.logger.WarnContext(ctx, "stripewebhook: rejected",
		"status", status,
		"reason", reason,
		"err", err.Error(),
	)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`{"error":"` + reason + `"}`))
}
