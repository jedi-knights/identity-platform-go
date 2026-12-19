// usage_reader.go is the ports.UsageReader implementation on top of
// Lago's self-hosted REST API. Powers the ADR-0033 Phase 2 metered-
// usage dashboard — a signed-in customer lands on /portal/dashboard,
// this reader pulls the current invoice-in-progress across every
// per-backend Lago subscription keyed on tenant_id, and the template
// renders the aggregated picture.
//
// Lago's native shape: one customer per tenant_id (external_customer_id),
// one subscription per backend (external_subscription_id). This reader
// walks GET /customers/{id}/subscriptions, then calls
// GET /customers/{id}/current_usage?external_subscription_id={sub} per
// subscription. N+1 by design — Lago does not expose a batched
// current-usage endpoint; the dashboard handler bounds the fan-out
// via its own context timeout.
package lago

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"

	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/ports"
)

// FetchUsage satisfies ports.UsageReader.FetchUsage.
//
// Returns an empty UsageSummary.Subscriptions (nil error) when the
// tenant has no active subscriptions — the dashboard template
// renders an empty-state card. Errors from Lago bubble up as
// apperrors.Internal via the shared decode path.
func (c *Client) FetchUsage(ctx context.Context, tenantID string) (*ports.UsageSummary, error) {
	if tenantID == "" {
		return nil, fmt.Errorf("login-ui/lago: FetchUsage requires tenantID")
	}
	subs, err := c.listSubscriptions(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	out := &ports.UsageSummary{TenantID: tenantID}
	for _, sub := range subs {
		usage, err := c.currentUsage(ctx, tenantID, sub.externalID)
		if err != nil {
			return nil, err
		}
		usage.PlanCode = sub.planCode
		out.Subscriptions = append(out.Subscriptions, *usage)
		out.MonthlyChargesCents += usage.AmountCents
		// All subscriptions in Lago under one customer share currency;
		// take the first non-empty value so an empty leading
		// subscription does not blank the summary.
		if out.Currency == "" && usage.Currency != "" {
			out.Currency = usage.Currency
		}
	}
	return out, nil
}

// subscriptionRef is the trimmed Lago subscription projection the
// usage-reader needs. Lago's /subscriptions response carries dozens
// of fields; we read exactly two to pass into current_usage.
type subscriptionRef struct {
	externalID string
	planCode   string
}

// listSubscriptions returns every subscription under tenantID.
// Status filter ("active, pending") keeps canceled rows off the
// dashboard — those customers see the empty-state summary in
// aggregate but their lapsed history is not surfaced as a
// "projected charges" line.
func (c *Client) listSubscriptions(ctx context.Context, tenantID string) ([]subscriptionRef, error) {
	q := url.Values{}
	q.Set("external_customer_id", tenantID)
	q.Set("status[]", "active")
	req, err := c.newRequest(ctx, http.MethodGet, "/api/v1/subscriptions?"+q.Encode(), nil)
	if err != nil {
		return nil, fmt.Errorf("list subscriptions: %w", err)
	}
	body, err := c.do(req)
	if err != nil {
		return nil, fmt.Errorf("list subscriptions: %w", err)
	}
	var wire struct {
		Subscriptions []struct {
			ExternalID string `json:"external_id"`
			PlanCode   string `json:"plan_code"`
		} `json:"subscriptions"`
	}
	if err := json.Unmarshal(body, &wire); err != nil {
		return nil, fmt.Errorf("decode subscriptions: %w", err)
	}
	refs := make([]subscriptionRef, 0, len(wire.Subscriptions))
	for _, s := range wire.Subscriptions {
		refs = append(refs, subscriptionRef{externalID: s.ExternalID, planCode: s.PlanCode})
	}
	return refs, nil
}

// currentUsage fetches the usage breakdown for one subscription.
// Lago's response shape:
//
//	{
//	  "customer_usage": {
//	    "amount_cents": 12345,
//	    "currency": "USD",
//	    "charges_usage": [
//	      {"units": "42", "amount_cents": 500,
//	       "billable_metric": {"code": "broker.publish.messages",
//	                          "name": "Broker publishes"}}
//	    ]
//	  }
//	}
func (c *Client) currentUsage(ctx context.Context, tenantID, externalSubscriptionID string) (*ports.UsageSubscription, error) {
	q := url.Values{}
	q.Set("external_subscription_id", externalSubscriptionID)
	path := "/api/v1/customers/" + url.PathEscape(tenantID) + "/current_usage?" + q.Encode()
	req, err := c.newRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, fmt.Errorf("current_usage request: %w", err)
	}
	body, err := c.do(req)
	if err != nil {
		return nil, fmt.Errorf("current_usage: %w", err)
	}
	var wire struct {
		CustomerUsage struct {
			AmountCents  int64  `json:"amount_cents"`
			Currency     string `json:"currency"`
			ChargesUsage []struct {
				Units          string `json:"units"`
				AmountCents    int64  `json:"amount_cents"`
				BillableMetric struct {
					Code string `json:"code"`
					Name string `json:"name"`
				} `json:"billable_metric"`
			} `json:"charges_usage"`
		} `json:"customer_usage"`
	}
	if err := json.Unmarshal(body, &wire); err != nil {
		return nil, fmt.Errorf("decode current_usage: %w", err)
	}
	out := &ports.UsageSubscription{
		ExternalSubscriptionID: externalSubscriptionID,
		AmountCents:            wire.CustomerUsage.AmountCents,
		Currency:               wire.CustomerUsage.Currency,
	}
	for _, c := range wire.CustomerUsage.ChargesUsage {
		out.Metrics = append(out.Metrics, ports.UsageMetric{
			Code:        c.BillableMetric.Code,
			DisplayName: c.BillableMetric.Name,
			UnitsCount:  parseUnitsCount(c.Units),
			AmountCents: c.AmountCents,
		})
	}
	return out, nil
}

// parseUnitsCount parses Lago's string-encoded units count into an
// int64. Lago encodes units as a numeric string because it uses the
// same field for integer counts and decimal-aggregated metrics; we
// drop any fractional part because every metric the portal surfaces
// today is integer-valued. Parse failure returns 0 — the dashboard
// renders zero, which an operator sees as "something's off with this
// subscription" rather than a template crash.
func parseUnitsCount(raw string) int64 {
	var n int64
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b == '.' {
			break // ignore fractional part
		}
		if b < '0' || b > '9' {
			return 0
		}
		n = n*10 + int64(b-'0')
	}
	return n
}
