// subscription_event_forwarder.go adds the ADR-0033 §4 lifecycle-
// event forwarder to the existing *PlanActivator. Shape-for-shape
// mirrors cutlineservice's forwarder — the two backends expose the
// same wire contract per ADR-0033 §4 and ADR-0006 §6.
package holocronservice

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
// SubscriptionEventForwarder port.
var _ ports.SubscriptionEventForwarder = (*PlanActivator)(nil)

// subscriptionEventWireRequest mirrors holocron's /internal/
// subscription_event JSON body (ADR-0006 §6).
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
// The remote endpoint is idempotent on (stripe_event_id, bundle_id).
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
// Caller closes the body.
func (a *PlanActivator) doSubscriptionEvent(ctx context.Context, body []byte) (*http.Response, error) {
	url := fmt.Sprintf("%s/internal/subscription_event", a.baseURL)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, apperrors.Wrap(apperrors.ErrCodeInternal, "building subscription event request", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpResp, err := a.httpClient.Do(httpReq)
	if err != nil {
		return nil, apperrors.Wrap(apperrors.ErrCodeInternal, "posting holocron subscription event", err)
	}
	return httpResp, nil
}

// interpretSubscriptionEventResponse converts the HTTP status into
// nil (success) or an apperror. 200 and 202 both succeed.
func interpretSubscriptionEventResponse(resp *http.Response) error {
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusAccepted {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}
	return decodeSubscriptionErrorResponse(resp)
}

// decodeSubscriptionErrorResponse maps a non-2xx HTTP status to an
// apperror.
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
		return apperrors.New(code, fmt.Sprintf("holocron subscription event: %s", resp.Status))
	}
	var body errorBody
	if err := json.Unmarshal(raw, &body); err != nil || body.Message == "" {
		return apperrors.New(code, fmt.Sprintf("holocron subscription event: %s", resp.Status))
	}
	return apperrors.New(code, fmt.Sprintf("holocron subscription event: %s: %s", resp.Status, body.Message))
}

// validateSubscriptionEvent enforces the wire-boundary invariants
// before the network call.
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
