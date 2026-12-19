// subscription_event_forwarder.go adds the ADR-0033 §4 lifecycle-
// event forwarder to the existing *PlanActivator. Reuses baseURL +
// httpClient because every call to cutline uses the same trust
// boundary (JWT via identity-platform-go issuer) and transport.
//
// Wire contract mirrors architecture/docs/adr/0005-cutline-
// externally-owned-stripe-subscription.md §3 (subscription event
// forwarding section).
package cutlineservice

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"github.com/jedi-knights/go-platform/apperrors"

	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/ports"
)

// Compile-time check: PlanActivator also satisfies the
// SubscriptionEventForwarder port — one adapter, two ports, one
// HTTP client / base URL / trust boundary.
var _ ports.SubscriptionEventForwarder = (*PlanActivator)(nil)

// subscriptionEventWireRequest mirrors cutline's /internal/
// subscription_event JSON body. Field shape must stay in lockstep
// with the receiving handler in cutline/internal/gateway/http.
type subscriptionEventWireRequest struct {
	TenantID             string `json:"tenant_id"`
	BundleID             string `json:"bundle_id"`
	StripeEventID        string `json:"stripe_event_id"`
	StripeEventType      string `json:"stripe_event_type"`
	StripeSubscriptionID string `json:"stripe_subscription_id,omitempty"`
	StripeInvoiceID      string `json:"stripe_invoice_id,omitempty"`
	SubscriptionStatus   string `json:"subscription_status,omitempty"`
}

// Dispatch satisfies ports.SubscriptionEventForwarder.Dispatch.
// The remote endpoint is idempotent on (stripe_event_id, bundle_id)
// so a replay from the aggregator's retry loop converges rather
// than double-applying the status change.
func (a *PlanActivator) Dispatch(ctx context.Context, event ports.SubscriptionEvent) error {
	if err := validateSubscriptionEvent(event); err != nil {
		return err
	}
	body, err := json.Marshal(subscriptionEventWireRequest{
		TenantID:             event.TenantID,
		BundleID:             event.BundleID,
		StripeEventID:        event.StripeEventID,
		StripeEventType:      event.StripeEventType,
		StripeSubscriptionID: event.StripeSubscriptionID,
		StripeInvoiceID:      event.StripeInvoiceID,
		SubscriptionStatus:   event.SubscriptionStatus,
	})
	if err != nil {
		return apperrors.Wrap(apperrors.ErrCodeInternal, "encoding subscription event", err)
	}
	resp, err := a.doSubscriptionEvent(ctx, body)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	return interpretSubscriptionEventResponse(resp)
}

// doSubscriptionEvent issues the POST and returns the raw response.
// Caller closes the body. Split out so the response-decoding path is
// not tangled with HTTP construction.
func (a *PlanActivator) doSubscriptionEvent(ctx context.Context, body []byte) (*http.Response, error) {
	url := fmt.Sprintf("%s/internal/subscription_event", a.baseURL)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, apperrors.Wrap(apperrors.ErrCodeInternal, "building subscription event request", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpResp, err := a.httpClient.Do(httpReq)
	if err != nil {
		return nil, apperrors.Wrap(apperrors.ErrCodeInternal, "posting cutline subscription event", err)
	}
	return httpResp, nil
}

// interpretSubscriptionEventResponse converts the HTTP status into
// either nil (accepted / idempotent no-op) or an apperror. 200 and
// 202 both succeed — 200 is the "applied" path and 202 is the
// "accepted for async processing" path cutline may return in a
// future iteration. Any other status surfaces as an apperror with
// the body's error message included when JSON-shaped.
func interpretSubscriptionEventResponse(resp *http.Response) error {
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusAccepted {
		// Drain the body so the connection returns to the pool.
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}
	return decodeSubscriptionErrorResponse(resp)
}

// decodeSubscriptionErrorResponse maps a non-2xx HTTP status to an
// apperror. Mirrors decodeErrorResponse's mapping so operator logs
// stay consistent across the two cutline call sites.
func decodeSubscriptionErrorResponse(resp *http.Response) error {
	code := apperrors.ErrCodeInternal
	switch resp.StatusCode {
	case http.StatusBadRequest:
		code = apperrors.ErrCodeBadRequest
	case http.StatusNotFound:
		code = apperrors.ErrCodeNotFound
	}
	raw, readErr := io.ReadAll(resp.Body)
	if readErr != nil {
		return apperrors.New(code, fmt.Sprintf("cutline subscription event: %s", resp.Status))
	}
	var body errorBody
	if err := json.Unmarshal(raw, &body); err != nil || body.Message == "" {
		return apperrors.New(code, fmt.Sprintf("cutline subscription event: %s", resp.Status))
	}
	return apperrors.New(code, fmt.Sprintf("cutline subscription event: %s: %s", resp.Status, body.Message))
}

// validateSubscriptionEvent enforces the wire-boundary invariants
// before the network call. TenantID / BundleID / StripeEventID /
// StripeEventType are always required — they are the idempotency
// key plus the dispatch-identity tuple. The two optional IDs
// (subscription, invoice) are omitted on events where they do not
// apply; SubscriptionStatus likewise.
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
