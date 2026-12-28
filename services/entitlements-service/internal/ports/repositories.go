// Package ports declares the interfaces the entitlements-service
// application layer depends on. Adapters (inbound HTTP, outbound
// memory/postgres) satisfy these interfaces so the application layer
// can be tested and swapped without touching business logic.
package ports

import (
	"context"
	"time"

	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/domain"
)

// ActivateAccountPlanInput is the input shape for PlanRepository.
// ActivateAccountPlan. ValidFrom is passed in from the application layer
// (not defaulted at the adapter) so tests can pin a deterministic
// timestamp and the write matches the audit event's timestamp exactly.
//
// TrialEndsAt is the resolved trial-expiry timestamp (ValidFrom +
// plan.TrialDays days) when the plan has a trial, or nil otherwise.
// Computed at the application layer so adapters stay side-effect-free
// — the catalog read and the clock live in one place.
type ActivateAccountPlanInput struct {
	AccountID          string
	PlanID             string
	LagoSubscriptionID string
	ValidFrom          time.Time
	TrialEndsAt        *time.Time
}

// PlanRepository reads the plan catalog and writes account_plans rows.
// The catalog is separate from AccountRepository because it has a
// distinct lifecycle — plans are edited by ops, accounts are created by
// users. Splitting the port lets memory-backed tests exercise plan
// activation without stubbing the seat surface.
type PlanRepository interface {
	// FindPlanByCode returns the plan row keyed by code (Lago plan.code)
	// or ErrCodeNotFound. Callers translate the plan_code the user
	// picked in login-ui into a plan_id for the account_plans FK.
	FindPlanByCode(ctx context.Context, code string) (*domain.Plan, error)

	// ActivateAccountPlan attaches a plan to an account. Idempotent by
	// (account_id, plan_id, valid_until IS NULL):
	//   - if an active row already exists for the same (account, plan),
	//     the existing row is returned with created=false.
	//   - if an active row exists for a *different* plan, ErrCodeConflict
	//     is returned — plan changes go through a distinct flow that
	//     closes the prior row first (out of scope for E5-S2).
	//   - otherwise the row is inserted and returned with created=true.
	ActivateAccountPlan(ctx context.Context, in ActivateAccountPlanInput) (*domain.AccountPlan, bool, error)

	// ListAutoProvisionPlans returns every catalog row with
	// auto_provision_on_signup = TRUE. Used by the signup auto-
	// provision hook — identity-service calls one endpoint per user
	// and the handler fans out to ActivatePlan for each returned plan.
	// Empty slice (nil error) when no plans are flagged.
	ListAutoProvisionPlans(ctx context.Context) ([]domain.Plan, error)

	// UpdateLagoStatusBySubscriptionID writes the Lago-reported
	// lifecycle value onto the active account_plan keyed by
	// lago_subscription_id (the Lago external_id, which is the
	// entitlements-service account_plans.id the subscription was
	// created with). Returns the matched row's account_id for audit
	// payloads, or empty string when no active row matches — the
	// Lago-webhook handler maps empty to a 200 OK rather than looping.
	//
	// lagoStatus must be one of ('active','trialing','past_due',
	// 'canceled'); the CHECK constraint on account_plans.lago_status
	// enforces this at the DB.
	//
	// Idempotent: applying the same status to the same row is a no-op
	// (same bytes rewritten). Callers (ApplyLagoSubscriptionEvent) do
	// not have to deduplicate replays.
	UpdateLagoStatusBySubscriptionID(ctx context.Context, lagoSubscriptionID, lagoStatus string) (accountID string, err error)

	// FindActivePlanForAccount returns the account's currently-active
	// account_plan joined against the plan catalog so the Lago sync
	// path has everything it needs (plan code, trial window, existing
	// lago_subscription_id) in one round-trip. Returns nil (not an
	// error) when the account has no active plan — signup auto-
	// provision may have skipped this account, or a previous plan was
	// closed.
	FindActivePlanForAccount(ctx context.Context, accountID string) (*ActivePlanForSync, error)

	// AttachLagoSubscriptionID writes externalSubscriptionID onto the
	// account_plan row's lago_subscription_id column. Idempotent on a
	// repeat with the same value; conflict is impossible because the
	// Lago webhook handler keys off this value — any mismatch between
	// what we told Lago and what we remember would silently drop
	// webhooks. Rejected on empty inputs; returns ErrCodeNotFound when
	// the row id does not exist.
	AttachLagoSubscriptionID(ctx context.Context, accountPlanID, externalSubscriptionID string) error
}

// ActivePlanForSync carries the subset of account_plan + plan.code
// the Lago sync path reads. Dedicated struct (not domain.AccountPlan)
// so adding future joined fields (plan.trial_days, seat_allowance)
// is a non-breaking field addition instead of a repository-wide
// churn.
type ActivePlanForSync struct {
	AccountPlan domain.AccountPlan
	PlanCode    string
}

// AccountRepository persists Account rows and their owner Seat. The
// personal-account create path is expressed as a single upsert method
// (UpsertPersonalAccount) so the repository can enforce the
// account/owner-seat pair atomically — the account and its owner seat
// are created in one transaction, or neither is created.
type AccountRepository interface {
	// UpsertPersonalAccount creates a personal account for userID + email
	// if none exists, or returns the existing account if one does. The
	// owner Seat is created in the same transaction on the create path.
	//
	// Idempotency key is domain.Account.UserID. Two concurrent calls with
	// the same userID must return the same account.
	UpsertPersonalAccount(ctx context.Context, userID, email string) (*domain.Account, error)

	// FindByUserID returns the personal account owned by userID, or a
	// not-found error when none exists.
	FindByUserID(ctx context.Context, userID string) (*domain.Account, error)

	// UpsertShellAccountByStripeCustomer creates a billing-only shell
	// account for stripeCustomerID or returns the existing shell when
	// one already exists. A shell account has NO owner seat — it is
	// created by the portal admin surface (ADR-0033 / ADR-0034) before
	// any user has signed in to claim it, and seats are attached later
	// when the owning user authenticates via login-ui.
	//
	// Idempotency key is stripeCustomerID — concurrent calls with the
	// same value must return the same account. Returns created=true
	// only on the insert path; the conflict path returns the existing
	// row with created=false so the HTTP adapter can distinguish
	// 201 Created from 200 OK.
	UpsertShellAccountByStripeCustomer(ctx context.Context, stripeCustomerID, displayName, billingEmail string) (acc *domain.Account, created bool, err error)

	// FindByStripeCustomerID returns the account attached to
	// stripeCustomerID, or ErrCodeNotFound when none exists. Used by
	// cutline's backfill (ADR-0005 §4) to translate every existing
	// cutline.customers.stripe_customer_id into an accounts.id UUID,
	// and by login-ui to look up the tenant_id for a resumed signup.
	FindByStripeCustomerID(ctx context.Context, stripeCustomerID string) (*domain.Account, error)

	// AttachLagoCustomer stores the Lago customer identifier returned
	// by an UpsertCustomer call against the Lago API for accountID.
	// Idempotent — a repeat call with the same value is a no-op; a
	// repeat call with a DIFFERENT value returns ErrCodeConflict to
	// prevent the sync layer from silently clobbering a previously
	// attached customer. Empty lagoCustomerID is rejected.
	AttachLagoCustomer(ctx context.Context, accountID, lagoCustomerID string) error
}

// SeatRepository is broken out from AccountRepository so future
// non-personal invite/admin flows can add seats without needing the
// full account-upsert surface.
type SeatRepository interface {
	// ListByAccount returns every seat attached to accountID.
	ListByAccount(ctx context.Context, accountID string) ([]domain.Seat, error)

	// ListByUserID returns every account seat userID occupies, joined
	// against the seat's account and (LEFT JOIN) the account's currently-
	// active plan. Empty slice (nil error) when the user has no seats.
	// Ordered by seat created_at ascending so callers see a stable
	// listing across calls.
	//
	// The join is materialised at the repository so login-ui can render
	// the switcher in a single round-trip; the alternative (list seats,
	// then fan out per-account plan reads) doubles latency and multiplies
	// pool contention.
	ListByUserID(ctx context.Context, userID string) ([]domain.UserSeatSummary, error)

	// SeatAllowance returns the number of seats the account's active
	// plan permits. When the account has no active plan_bundles row
	// (typical for freshly-created personal accounts before checkout),
	// returns the default personal-account allowance of 1.
	//
	// Application-layer callers should treat "at allowance" as a
	// user-visible error (the invite / add-seat request is refused
	// with an "upgrade your plan" message), not an infrastructure
	// failure.
	SeatAllowance(ctx context.Context, accountID string) (int, error)

	// FindSeat returns the seat (accountID, userID) tuple identifies,
	// or a not-found error when no such row exists. Used by the
	// remove-seat authorisation path so the application layer can
	// distinguish "no such seat" (404) from "requester lacks the
	// role to remove it" (403).
	FindSeat(ctx context.Context, accountID, userID string) (*domain.Seat, error)

	// Remove deletes the seat (accountID, userID) identifies.
	// Returns a not-found error when no such seat exists — callers
	// should probe with FindSeat first when they need to distinguish
	// "already removed" from other failures.
	Remove(ctx context.Context, accountID, userID string) error

	// SwapOwner atomically demotes oldOwnerUserID from owner → admin
	// and promotes newOwnerUserID → owner within accountID. Both seats
	// must exist and oldOwnerUserID must currently be the owner —
	// implementations validate under the same lock/transaction that
	// performs the update so an interleaved probe cannot see one seat
	// updated without the other.
	//
	// Returns a not-found error when either seat is missing, and a
	// conflict error when oldOwnerUserID is not currently the owner
	// (application-layer callers surface both to the client — the
	// distinction is diagnostic, not policy-critical).
	SwapOwner(ctx context.Context, accountID, oldOwnerUserID, newOwnerUserID string) error
}

// LagoClient is the outbound port for talking to self-hosted Lago.
// Needed by the billing-portal use case to:
//
//  1. Upsert a customer row in Lago on first portal visit so there is
//     something for a Stripe payment method to attach to.
//  2. Upsert the aurora-pro (or other) subscription with its trial
//     window pinned to the entitlements-service account_plan row —
//     Lago's own trial_period is overridden by trial_ended_at so the
//     two catalogs stay in lockstep instead of drifting.
//  3. Generate a short-lived signed customer-portal URL the caller
//     redirects the user to for payment-method capture.
//
// Nil implementation (unwired LAGO_API_URL) is the signal to the
// application layer to return ErrCodeFailedPrecondition on billing-
// portal calls — matches the UserPlansFetcher / UserEntitlementsFetcher
// degradation convention used elsewhere in the service.
type LagoClient interface {
	// UpsertCustomer creates or updates the Lago customer keyed by
	// externalCustomerID (the entitlements-service account.id).
	// Returns the server-side Lago customer id Lago returns on
	// create/update.
	UpsertCustomer(ctx context.Context, externalCustomerID, name, email string) (lagoCustomerID string, err error)

	// UpsertSubscription creates or updates the subscription keyed
	// by externalSubscriptionID (the account_plans.id). planCode
	// must match a plan already defined in Lago (one of the JSONs in
	// infra/lago/plans). subscriptionAt + trialEndedAt pin the time-
	// line to the entitlements-service row so Lago's trial clock
	// matches account_plan.trial_ends_at exactly. trialEndedAt may
	// be the zero Time, in which case Lago uses the plan's default
	// trial_period.
	UpsertSubscription(ctx context.Context, in UpsertSubscriptionInput) (lagoSubscriptionID string, err error)

	// GeneratePortalURL returns Lago's signed hosted-portal URL for
	// externalCustomerID. The URL carries a short-lived token; the
	// caller forwards it to the user via a single redirect.
	GeneratePortalURL(ctx context.Context, externalCustomerID string) (portalURL string, err error)
}

// UpsertSubscriptionInput pins the UpsertSubscription contract in one
// struct so adding future knobs (billing_time, ending_at) is a
// non-breaking field addition instead of a signature churn.
type UpsertSubscriptionInput struct {
	ExternalCustomerID     string
	ExternalSubscriptionID string
	PlanCode               string
	SubscriptionAt         time.Time
	TrialEndedAt           time.Time // zero = use the Lago plan's default
}

// EntitlementRepository reads the per-(user × app) entitlement
// projection auth-server needs at token-issuance time. Separate port
// (not folded into AccountRepository) so a future read-replica hop,
// cache layer, or dedicated read model can swap in without touching
// the account/seat write surface.
//
// Rows carry the raw ingredients (TrialEndsAt, LagoSubscriptionID) but
// NOT the derived Status — the application layer applies
// [domain.ComputeEntitlementStatus] with its injected clock so the
// trial boundary is evaluated at one point in the call graph.
type EntitlementRepository interface {
	// ListAppEntitlementsByUser returns every (user × app) row the user
	// has access to through one of their active seats + account plans.
	// Empty slice (nil error) when the user has no entitlements.
	// Ordered by AppCode so callers see a stable listing.
	ListAppEntitlementsByUser(ctx context.Context, userID string) ([]domain.AppEntitlement, error)
}

// InviteRepository persists account invites — the sending half of the
// invite flow (E7-S2). The accepting half lives in a follow-up story.
type InviteRepository interface {
	// Insert persists a new invite and returns it with its generated
	// ID and timestamps populated. inv.RawToken is not persisted —
	// the caller must have already hashed it into inv.TokenHash.
	Insert(ctx context.Context, inv domain.Invite) (*domain.Invite, error)

	// CountOpen returns the number of open (pending, not-expired) invites
	// on the account. Used by the seat-allowance check so an operator
	// cannot over-invite by racing multiple POSTs before anyone
	// accepts.
	CountOpen(ctx context.Context, accountID string) (int, error)
}
