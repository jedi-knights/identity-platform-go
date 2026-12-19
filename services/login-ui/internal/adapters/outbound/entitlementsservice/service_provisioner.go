// service_provisioner.go bridges the existing AccountPlanActivator
// path (POST /accounts/{account_id}/plans) onto the generic
// ServiceProvisioner port introduced for the portal fan-out
// (ADR-0033 §2 and §5).
//
// The bridge lets the aggregator dispatch every bundle through one
// port shape — cutline/holocron hit their own /internal/provision
// endpoints; OAuth/MCP/Holocron-entitlement bundles route to this
// adapter which translates to the ActivatePlan call.
//
// No new entitlements-service endpoint is involved. Per ADR-0033 §5,
// entitlements-service extends by seed data (MCP + Holocron bundles
// as ADR-0028 catalog rows); the existing ActivatePlan surface
// handles every one.

package entitlementsservice

import (
	"context"

	"github.com/jedi-knights/go-platform/apperrors"

	"github.com/ocrosby/identity-platform-go/services/login-ui/internal/ports"
)

// ServiceID is the stable identifier the aggregator keys on when
// dispatching to this provisioner. Exported as a constant so other
// packages refer to the same string.
const ServiceID = "entitlements"

// Compile-time check: ServiceProvisionerBridge satisfies the
// generic port. Interface drift fails the build at the declaration
// site.
var _ ports.ServiceProvisioner = (*ServiceProvisionerBridge)(nil)

// ServiceProvisionerBridge adapts the existing *PlanActivator into
// the generic ServiceProvisioner shape. Owns no HTTP machinery of
// its own — delegates to the wrapped PlanActivator's
// ActivatePlan path.
//
// Translation rules:
//   - ProvisionRequest.TenantID    -> ActivatePlanRequest.AccountID
//   - ProvisionRequest.BundleID    -> ActivatePlanRequest.PlanCode
//   - ProvisionRequest.StripeSessionID carried via LagoSubscriptionID
//     until the entitlements-service plan-attach endpoint grows a
//     dedicated stripe_session_id field. Idempotency semantics are
//     unaffected — the entitlements endpoint is idempotent on
//     (account_id, plan_code) already (ADR-0028), and the Stripe
//     session id only distinguishes a retry from a fresh checkout
//     one layer up at the aggregator.
//
// The ProvisionResponse projection carries PlanTier through from
// ActivatePlanResult. OAuth-client credentials are empty — this
// bridge does not mint clients; the OAuth-only bundles entitled
// here are consumed by the user signing in to login-ui itself, not
// by minting a per-tenant client (that is the identity-platform
// side of things, out of this port's scope).
type ServiceProvisionerBridge struct {
	activator *PlanActivator
}

// NewServiceProvisionerBridge wraps an existing *PlanActivator so
// the aggregator can dispatch to it as a ServiceProvisioner.
// activator must be non-nil — a misconfigured composition root
// should fail loudly at startup.
func NewServiceProvisionerBridge(activator *PlanActivator) *ServiceProvisionerBridge {
	if activator == nil {
		panic("entitlementsservice: NewServiceProvisionerBridge called with nil activator")
	}
	return &ServiceProvisionerBridge{activator: activator}
}

// ServiceID satisfies ports.ServiceProvisioner.ServiceID.
func (b *ServiceProvisionerBridge) ServiceID() string { return ServiceID }

// Provision satisfies ports.ServiceProvisioner.Provision by
// translating to the existing ActivatePlan call. The error path
// bubbles ActivatePlan's apperrors unchanged — the aggregator
// handles apperrors.BadRequest / NotFound / Internal mapping
// uniformly across every provisioner.
func (b *ServiceProvisionerBridge) Provision(ctx context.Context, req ports.ProvisionRequest) (*ports.ProvisionResponse, error) {
	if err := validateProvisionRequest(req); err != nil {
		return nil, err
	}
	result, err := b.activator.ActivatePlan(ctx, ports.ActivatePlanRequest{
		AccountID:          req.TenantID,
		PlanCode:           req.BundleID,
		LagoSubscriptionID: req.StripeSessionID,
	})
	if err != nil {
		return nil, err
	}
	return &ports.ProvisionResponse{
		ServiceID: ServiceID,
		// ActivatePlan does not currently report the created bool back
		// at the port level (the HTTP adapter maps 201 vs 200 and then
		// collapses them). Default Created=true keeps the handler path
		// "returns fresh credentials" working; when a future
		// ActivatePlanResult carries the created flag, propagate it
		// here.
		Created:  true,
		PlanTier: result.PlanTier,
	}, nil
}

// validateProvisionRequest mirrors the sibling adapters so the
// obvious BadRequest cases never reach the HTTP client. Translation
// requirements layer on top of the generic port validation:
//   - TenantID is the entitlements account_id, so it may NOT be
//     empty.
//   - BundleID is the plan_code, same.
//
// Email + StripeSessionID are permitted empty at this port — the
// entitlements-service plan-attach endpoint does not require them.
// The aggregator still demands them at its boundary so the cutline
// and holocron provisioners receive consistent inputs.
func validateProvisionRequest(req ports.ProvisionRequest) error {
	if req.TenantID == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "tenant_id is required")
	}
	if req.BundleID == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "bundle_id is required")
	}
	return nil
}
