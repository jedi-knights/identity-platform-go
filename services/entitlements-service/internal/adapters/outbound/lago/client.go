// Package lago is the outbound HTTP adapter for self-hosted Lago
// (infra/lago). Implements ports.LagoClient against Lago's REST API
// without pulling in a Lago-specific SDK — the surface we need is
// three endpoints and the shape is stable enough that direct HTTP
// calls read more cleanly than a third-party dependency would.
//
// Composes with ADR-0019 (Lago is the billing engine) and ADR-0028
// (plan.code is the join key between entitlements-service and Lago).
// The plan body landing in Lago is defined in infra/lago/plans/
// aurora-pro.json (identity-platform-go #344).
package lago

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/jedi-knights/go-platform/apperrors"

	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/ports"
)

// Compile-time assertion so a port drift surfaces at build time.
var _ ports.LagoClient = (*Client)(nil)

// Client is the self-hosted Lago REST client. baseURL must be the
// schemed root with no trailing slash (e.g. http://localhost:3000 via
// `fly proxy -a jk-lago-api 3000:3000`). apiKey is the Bearer token
// Lago hands out in the admin UI under Developers → API keys.
type Client struct {
	baseURL    string
	apiKey     string
	httpClient *http.Client
}

// NewClient constructs the adapter. Nil httpClient is rejected so a
// mis-composed container fails at startup rather than panicking on
// the first portal request.
func NewClient(baseURL, apiKey string, httpClient *http.Client) *Client {
	if httpClient == nil {
		panic("lago: NewClient called with nil http.Client")
	}
	return &Client{baseURL: baseURL, apiKey: apiKey, httpClient: httpClient}
}

// doJSON issues a single JSON request against Lago. body may be nil
// for GETs; out may be nil when the caller does not need to decode
// the response. Returns ErrCodeInternal for transport / non-2xx /
// decode failures — the caller decides whether to surface or wrap.
// Control flow is split across three helpers to keep this function
// at a reviewable size and inside the gocyclo budget.
func (c *Client) doJSON(ctx context.Context, method, path string, body, out any) (retErr error) {
	req, err := c.buildRequest(ctx, method, path, body)
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return apperrors.Wrap(apperrors.ErrCodeInternal, "lago request failed", err)
	}
	defer func() {
		if cerr := resp.Body.Close(); cerr != nil && retErr == nil {
			retErr = apperrors.Wrap(apperrors.ErrCodeInternal, "close lago response", cerr)
		}
	}()
	return decodeLagoResponse(resp, method, path, out)
}

// buildRequest marshals the body (when present), builds the HTTP
// request, and stamps Lago's auth + content headers. Split from
// doJSON so the orchestration stays inside the gocyclo budget.
//
// Passes a literal nil (not a typed-nil *bytes.Reader) through
// NewRequestWithContext's io.Reader parameter when there is no body —
// go's io.Reader interface wraps typed-nil pointers as non-nil and
// NewRequestWithContext proceeds to call .Len() on the pointer, which
// panics. The explicit branch is uglier than passing a helper but it
// is the only reliable way to avoid that trap.
func (c *Client) buildRequest(ctx context.Context, method, path string, body any) (*http.Request, error) {
	var req *http.Request
	var err error
	if body == nil {
		req, err = http.NewRequestWithContext(ctx, method, c.baseURL+path, nil)
	} else {
		raw, mErr := json.Marshal(body)
		if mErr != nil {
			return nil, apperrors.Wrap(apperrors.ErrCodeInternal, "marshal lago request", mErr)
		}
		req, err = http.NewRequestWithContext(ctx, method, c.baseURL+path, bytes.NewReader(raw))
	}
	if err != nil {
		return nil, apperrors.Wrap(apperrors.ErrCodeInternal, "build lago request", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return req, nil
}

// decodeLagoResponse checks the response status and, when a decode
// target is supplied, reads the JSON body into it.
func decodeLagoResponse(resp *http.Response, method, path string, out any) error {
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return apperrors.New(apperrors.ErrCodeInternal,
			fmt.Sprintf("lago %s %s returned %d", method, path, resp.StatusCode))
	}
	if out == nil {
		return nil
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return apperrors.Wrap(apperrors.ErrCodeInternal, "decode lago response", err)
	}
	return nil
}

// upsertCustomerRequest is Lago's POST /api/v1/customers body. We
// only populate the fields entitlements-service owns; Lago retains
// all other properties already attached to the customer on an
// upsert (idempotent on external_id).
type upsertCustomerRequest struct {
	Customer upsertCustomerBody `json:"customer"`
}

type upsertCustomerBody struct {
	ExternalID string `json:"external_id"`
	Name       string `json:"name,omitempty"`
	Email      string `json:"email,omitempty"`
	Currency   string `json:"currency,omitempty"`
}

type upsertCustomerResponse struct {
	Customer struct {
		LagoID string `json:"lago_id"`
	} `json:"customer"`
}

// UpsertCustomer POSTs to /api/v1/customers. Lago treats a repeat
// call with the same external_id as an update, so this method is
// safely idempotent from the caller's perspective.
func (c *Client) UpsertCustomer(ctx context.Context, externalCustomerID, name, email string) (string, error) {
	if externalCustomerID == "" {
		return "", apperrors.New(apperrors.ErrCodeBadRequest, "external_customer_id is required")
	}
	req := upsertCustomerRequest{
		Customer: upsertCustomerBody{
			ExternalID: externalCustomerID,
			Name:       name,
			Email:      email,
			Currency:   "USD",
		},
	}
	var resp upsertCustomerResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/customers", req, &resp); err != nil {
		return "", err
	}
	if resp.Customer.LagoID == "" {
		return "", apperrors.New(apperrors.ErrCodeInternal, "lago returned empty customer.lago_id")
	}
	return resp.Customer.LagoID, nil
}

// upsertSubscriptionRequest is Lago's POST /api/v1/subscriptions
// body. We pin subscription_at + trial_ended_at to the entitlements-
// service account_plan row so Lago's clock matches ours exactly.
type upsertSubscriptionRequest struct {
	Subscription upsertSubscriptionBody `json:"subscription"`
}

type upsertSubscriptionBody struct {
	ExternalCustomerID string `json:"external_customer_id"`
	PlanCode           string `json:"plan_code"`
	ExternalID         string `json:"external_id"`
	SubscriptionAt     string `json:"subscription_at,omitempty"`
	TrialEndedAt       string `json:"trial_ended_at,omitempty"`
}

type upsertSubscriptionResponse struct {
	Subscription struct {
		LagoID string `json:"lago_id"`
	} `json:"subscription"`
}

// UpsertSubscription POSTs to /api/v1/subscriptions. Lago treats a
// repeat call with the same external_id as an idempotent upsert.
// SubscriptionAt and TrialEndedAt override Lago's own trial_period
// so trial clocks stay in lockstep with account_plan.trial_ends_at.
func (c *Client) UpsertSubscription(ctx context.Context, in ports.UpsertSubscriptionInput) (string, error) {
	if err := validateUpsertSubscription(in); err != nil {
		return "", err
	}
	req := upsertSubscriptionRequest{
		Subscription: upsertSubscriptionBody{
			ExternalCustomerID: in.ExternalCustomerID,
			PlanCode:           in.PlanCode,
			ExternalID:         in.ExternalSubscriptionID,
			SubscriptionAt:     isoOrEmpty(in.SubscriptionAt),
			TrialEndedAt:       isoOrEmpty(in.TrialEndedAt),
		},
	}
	var resp upsertSubscriptionResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/subscriptions", req, &resp); err != nil {
		return "", err
	}
	if resp.Subscription.LagoID == "" {
		return "", apperrors.New(apperrors.ErrCodeInternal, "lago returned empty subscription.lago_id")
	}
	return resp.Subscription.LagoID, nil
}

func validateUpsertSubscription(in ports.UpsertSubscriptionInput) error {
	if in.ExternalCustomerID == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "external_customer_id is required")
	}
	if in.PlanCode == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "plan_code is required")
	}
	if in.ExternalSubscriptionID == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "external_subscription_id is required")
	}
	return nil
}

func isoOrEmpty(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// portalURLResponse mirrors GET /api/v1/customers/{external_id}/portal_url.
type portalURLResponse struct {
	Customer struct {
		PortalURL string `json:"portal_url"`
	} `json:"customer"`
}

// GeneratePortalURL fetches the customer-portal URL for externalCustomerID.
// Lago returns a short-lived signed URL — the caller redirects the
// user to it directly rather than storing it.
func (c *Client) GeneratePortalURL(ctx context.Context, externalCustomerID string) (string, error) {
	if externalCustomerID == "" {
		return "", apperrors.New(apperrors.ErrCodeBadRequest, "external_customer_id is required")
	}
	var resp portalURLResponse
	path := "/api/v1/customers/" + externalCustomerID + "/portal_url"
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &resp); err != nil {
		return "", err
	}
	if resp.Customer.PortalURL == "" {
		return "", apperrors.New(apperrors.ErrCodeInternal, "lago returned empty portal_url")
	}
	return resp.Customer.PortalURL, nil
}
