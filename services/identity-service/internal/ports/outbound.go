package ports

import "context"

// EntitlementsAccountCreator is identity-service's outbound port to
// entitlements-service. Register calls CreatePersonalAccount after
// userRepo.Save so every new user gets a personal account without
// extra client-side calls (E7-S1c / #211).
//
// Implementations must be idempotent — Register retries or duplicate
// signup requests should not produce two accounts for the same userID.
// The upstream entitlements-service endpoint (POST /accounts/personal)
// enforces this on the accounts.user_id partial-unique index.
//
// A no-op implementation exists for deployments where
// IDENTITY_ENTITLEMENTS_SERVICE_URL is unset — Register succeeds and
// AccountID comes back empty. Consumers should treat empty AccountID
// as "entitlements not configured", not as failure.
type EntitlementsAccountCreator interface {
	// CreatePersonalAccount asks entitlements-service to create (or
	// return the existing) personal account for userID + email.
	// Returns the entitlements-service account ID on success.
	CreatePersonalAccount(ctx context.Context, userID, email string) (accountID string, err error)

	// AutoProvisionDefaultPlans asks entitlements-service to activate
	// every catalog plan flagged auto_provision_on_signup=TRUE for
	// userID's personal account. Called by Register right after
	// CreatePersonalAccount so the trial clock on apps like Aurora
	// starts at signup time, not on the user's first app visit.
	//
	// Implementations must be idempotent — a retry or a duplicate
	// signup must not stack two active subscriptions on the same
	// account. The upstream service enforces this via ActivatePlan's
	// (account_id, plan_id, valid_until IS NULL) idempotency key.
	//
	// Register treats this call as NON-FATAL: an entitlements-service
	// outage that drops the auto-provision POST must not block a user
	// from signing up, so the error is logged and signup proceeds.
	// The signed-in user can still reach apps; the claim enricher will
	// return no entitlements and the app's gate decides how to degrade.
	AutoProvisionDefaultPlans(ctx context.Context, userID string) error
}
