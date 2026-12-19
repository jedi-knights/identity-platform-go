// Package cutlineservice is the login-ui outbound adapter for
// cutline's POST /internal/provision endpoint, per ADR-0033 and
// architecture/docs/adr/0005-cutline-externally-owned-stripe-
// subscription.md §2.
//
// The adapter is deliberately thin: JSON-in, JSON-out, no retry loop
// of its own (the aggregator holds the retry policy because
// idempotency guarantees belong at the orchestration layer, not here).
// A compile-time interface check pins the ServiceProvisioner contract
// so a port-shape drift fails the build rather than a runtime surprise.
package cutlineservice

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/jedi-knights/go-platform/apperrors"

	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/ports"
)

// ServiceID is the stable identifier the aggregator keys on when
// dispatching to this provisioner. Exported as a constant so other
// packages can refer to the same string without stringifying.
const ServiceID = "cutline"

// Compile-time check: PlanActivator implements ports.ServiceProvisioner.
// Interface drift fails the build at the declaration site (ADR-0005
// pattern) — one of the five load-bearing invariants from ADR-0001.
var _ ports.ServiceProvisioner = (*PlanActivator)(nil)

// PlanActivator calls cutline's POST /internal/provision. The remote
// endpoint is idempotent on (tenant_id, bundle_id, stripe_session_id),
// so a caller-side retry after a lost response converges on the
// existing customer row rather than minting a duplicate OAuth client.
type PlanActivator struct {
	baseURL    string
	httpClient *http.Client
}

// NewPlanActivator returns a PlanActivator that calls the given
// cutline base URL. baseURL must NOT include the /internal/provision
// path; the adapter appends it.
func NewPlanActivator(baseURL string, httpClient *http.Client) *PlanActivator {
	return &PlanActivator{baseURL: baseURL, httpClient: httpClient}
}

// ServiceID satisfies ports.ServiceProvisioner.ServiceID.
func (a *PlanActivator) ServiceID() string { return ServiceID }

// provisionWireRequest mirrors cutline's /internal/provision JSON
// body shape (architecture ADR-0005 §2). Field shape must stay in
// lockstep with the receiving handler in
// cutline/internal/gateway/http/internal_provision.go; a break here
// is caught by the cross-repo acceptance test, not by the compiler.
type provisionWireRequest struct {
	TenantID        string `json:"tenant_id"`
	BundleID        string `json:"bundle_id"`
	StripeSessionID string `json:"stripe_session_id"`
	Email           string `json:"email"`
}

// provisionWireResponse mirrors cutline's response shape. Only
// non-empty fields are returned — cutline follows omitempty so an
// idempotent replay omits oauth_client_secret_cleartext. The
// `created` flag lets the aggregator distinguish 201 from 200
// without a timestamp sniff.
type provisionWireResponse struct {
	CustomerID                 string `json:"customer_id"`
	OAuthClientID              string `json:"oauth_client_id"`
	OAuthClientSecretCleartext string `json:"oauth_client_secret_cleartext,omitempty"`
	PlanTier                   string `json:"plan_tier"`
	Created                    bool   `json:"created"`
}

// Provision satisfies ports.ServiceProvisioner.Provision. Wire-shape
// validation runs before the network call so the obvious invalid-
// input cases pay no round-trip cost.
func (a *PlanActivator) Provision(ctx context.Context, req ports.ProvisionRequest) (*ports.ProvisionResponse, error) {
	if err := validateProvisionRequest(req); err != nil {
		return nil, err
	}
	body, err := json.Marshal(provisionWireRequest{
		TenantID:        req.TenantID,
		BundleID:        req.BundleID,
		StripeSessionID: req.StripeSessionID,
		Email:           req.Email,
	})
	if err != nil {
		return nil, apperrors.Wrap(apperrors.ErrCodeInternal, "encoding provision request", err)
	}
	resp, err := a.doProvision(ctx, body)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	return decodeProvisionResponse(resp)
}

// doProvision issues the POST and returns the raw response. The
// caller closes the body. Separated from Provision so the error-
// mapping path is uncluttered by HTTP construction.
func (a *PlanActivator) doProvision(ctx context.Context, body []byte) (*http.Response, error) {
	url := fmt.Sprintf("%s/internal/provision", a.baseURL)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, apperrors.Wrap(apperrors.ErrCodeInternal, "building provision request", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpResp, err := a.httpClient.Do(httpReq)
	if err != nil {
		return nil, apperrors.Wrap(apperrors.ErrCodeInternal, "posting cutline provision", err)
	}
	return httpResp, nil
}

// decodeProvisionResponse translates the HTTP response into the
// generic ports.ProvisionResponse. Status codes 200 and 201 both
// succeed; cutline distinguishes them via `created` in the body, so
// the HTTP status is informational here. Any other status surfaces
// as an apperror with the body's error message included when the
// response is JSON-shaped, so an operator sees cutline's own
// explanation (not just "unexpected status").
func decodeProvisionResponse(resp *http.Response) (*ports.ProvisionResponse, error) {
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, decodeErrorResponse(resp)
	}
	var wire provisionWireResponse
	if err := json.NewDecoder(resp.Body).Decode(&wire); err != nil {
		return nil, apperrors.Wrap(apperrors.ErrCodeInternal, "decoding provision response", err)
	}
	return &ports.ProvisionResponse{
		ServiceID:                  ServiceID,
		Created:                    wire.Created,
		OAuthClientID:              wire.OAuthClientID,
		OAuthClientSecretCleartext: wire.OAuthClientSecretCleartext,
		PlanTier:                   wire.PlanTier,
	}, nil
}

// errorBody is the wire shape cutline's handler returns on 4xx/5xx.
// Matches internal_provision.go::writeError in the cutline repo.
type errorBody struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

// decodeErrorResponse maps a non-2xx HTTP status to the right
// apperrors code. 400 → BadRequest, 404 → NotFound, 500+ → Internal,
// anything else → Internal. Body message (when JSON-shaped) is
// included in the apperror so operators see cutline's explanation.
func decodeErrorResponse(resp *http.Response) error {
	code := apperrors.ErrCodeInternal
	switch resp.StatusCode {
	case http.StatusBadRequest:
		code = apperrors.ErrCodeBadRequest
	case http.StatusNotFound:
		code = apperrors.ErrCodeNotFound
	}
	raw, readErr := io.ReadAll(resp.Body)
	if readErr != nil {
		return apperrors.New(code, fmt.Sprintf("cutline provision: %s", resp.Status))
	}
	var body errorBody
	if err := json.Unmarshal(raw, &body); err != nil || body.Message == "" {
		return apperrors.New(code, fmt.Sprintf("cutline provision: %s", resp.Status))
	}
	return apperrors.New(code, fmt.Sprintf("cutline provision: %s: %s", resp.Status, body.Message))
}

// validateProvisionRequest enforces required fields before the
// adapter builds a request. All four fields propagate to the cutline
// side where they are again validated — checking here saves a
// network round-trip on the obvious cases.
func validateProvisionRequest(req ports.ProvisionRequest) error {
	if req.TenantID == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "tenant_id is required")
	}
	if req.BundleID == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "bundle_id is required")
	}
	if req.StripeSessionID == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "stripe_session_id is required")
	}
	if req.Email == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "email is required")
	}
	return nil
}

// Expose a sentinel so handler-level tests can distinguish "cutline
// said no" from "network failed." Lets the aggregator's eventual
// log-line discriminate.
var ErrBackend = errors.New("cutline backend rejected provision")
