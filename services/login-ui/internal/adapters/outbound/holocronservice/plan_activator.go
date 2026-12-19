// Package holocronservice is the login-ui outbound adapter for
// holocron's POST /internal/provision endpoint, per ADR-0033 and
// architecture/docs/adr/0006-holocron-audit-and-portfolio-billing.md
// §5.
//
// Shape-for-shape mirrors cutlineservice.PlanActivator — the two
// backends expose the same wire contract per ADR-0033 §2 — with two
// response-field additions (wire_endpoint, quota_profile) that
// holocron populates and cutline leaves empty. The aggregator reads
// both through the generic ports.ProvisionResponse without branching
// on the backend identity.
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

// ServiceID is the stable identifier the aggregator keys on when
// dispatching to this provisioner.
const ServiceID = "holocron"

// Compile-time check: PlanActivator implements ports.ServiceProvisioner.
var _ ports.ServiceProvisioner = (*PlanActivator)(nil)

// PlanActivator calls holocron's POST /internal/provision. The
// remote endpoint is idempotent on
// (tenant_id, bundle_id, stripe_session_id), matching cutline's
// shape, so the aggregator's retry loop is backend-agnostic.
type PlanActivator struct {
	baseURL    string
	httpClient *http.Client
}

// NewPlanActivator returns a PlanActivator that calls the given
// holocron base URL. baseURL must NOT include the /internal/provision
// path; the adapter appends it. In production the baseURL points at
// the broker's private listener on :9095 (ADR-0006 §5); in tests it
// points at an httptest.Server.
func NewPlanActivator(baseURL string, httpClient *http.Client) *PlanActivator {
	return &PlanActivator{baseURL: baseURL, httpClient: httpClient}
}

// ServiceID satisfies ports.ServiceProvisioner.ServiceID.
func (a *PlanActivator) ServiceID() string { return ServiceID }

// provisionWireRequest mirrors holocron's /internal/provision JSON
// body shape (ADR-0006 §5). Field shape must stay in lockstep with
// the receiving handler in
// holocron/broker/internal/provisioning/handler.go.
type provisionWireRequest struct {
	TenantID        string `json:"tenant_id"`
	BundleID        string `json:"bundle_id"`
	StripeSessionID string `json:"stripe_session_id"`
	Email           string `json:"email"`
}

// provisionWireResponse mirrors holocron's response shape. Includes
// wire_endpoint and quota_profile beyond the common OAuth-client
// fields — holocron populates these so the customer knows where to
// connect and what bucket they're on. cutline leaves them empty.
type provisionWireResponse struct {
	TenantID                   string `json:"tenant_id"`
	OAuthClientID              string `json:"oauth_client_id"`
	OAuthClientSecretCleartext string `json:"oauth_client_secret_cleartext,omitempty"`
	WireEndpoint               string `json:"wire_endpoint"`
	QuotaProfile               string `json:"quota_profile"`
	Created                    bool   `json:"created"`
}

// Provision satisfies ports.ServiceProvisioner.Provision. Mirrors
// cutlineservice.PlanActivator.Provision — same shape, different
// path, so the aggregator's dispatch logic doesn't fork on
// per-backend wire details.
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

// doProvision issues the POST and returns the raw response.
func (a *PlanActivator) doProvision(ctx context.Context, body []byte) (*http.Response, error) {
	url := fmt.Sprintf("%s/internal/provision", a.baseURL)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, apperrors.Wrap(apperrors.ErrCodeInternal, "building provision request", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpResp, err := a.httpClient.Do(httpReq)
	if err != nil {
		return nil, apperrors.Wrap(apperrors.ErrCodeInternal, "posting holocron provision", err)
	}
	return httpResp, nil
}

// decodeProvisionResponse translates the HTTP response into the
// generic ports.ProvisionResponse. 200 and 201 both succeed —
// `created` on the body is the authoritative discriminator.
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
		WireEndpoint:               wire.WireEndpoint,
		QuotaProfile:               wire.QuotaProfile,
	}, nil
}

// errorBody matches holocron's handler error shape (holocron
// broker/internal/provisioning/handler.go::writeError).
type errorBody struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

// decodeErrorResponse maps a non-2xx status to the right apperrors
// code and includes the backend's message when the body is JSON.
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
		return apperrors.New(code, fmt.Sprintf("holocron provision: %s", resp.Status))
	}
	var body errorBody
	if err := json.Unmarshal(raw, &body); err != nil || body.Message == "" {
		return apperrors.New(code, fmt.Sprintf("holocron provision: %s", resp.Status))
	}
	return apperrors.New(code, fmt.Sprintf("holocron provision: %s: %s", resp.Status, body.Message))
}

// validateProvisionRequest enforces required fields before the
// adapter builds a request.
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
