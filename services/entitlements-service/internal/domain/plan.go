package domain

import "time"

// Plan is the catalog projection matching one row of the plans table.
// Kept minimal — only the fields callers outside the catalog editor
// consume. Seat allowance and tier travel here so the account-activation
// path can log the tier without a second lookup.
type Plan struct {
	ID            string
	Code          string
	DisplayName   string
	Tier          string
	SeatAllowance int
	// TrialDays is the number of whole days a fresh activation of
	// this plan stays in "trialing" state before Lago starts billing.
	// 0 = no trial (every free plan and any add-on that bills from
	// day one). ActivatePlan resolves this to an absolute
	// AccountPlan.TrialEndsAt at row-creation time so a later catalog
	// edit does not retroactively shorten or lengthen a live user's
	// trial.
	TrialDays int
	// AutoProvisionOnSignup flags the plan for automatic activation on
	// a new user's personal account at signup time. identity-service
	// calls POST /users/{user_id}/auto-provision after creating the
	// personal account; the handler enumerates every plan with this
	// flag and calls ActivatePlan for each (idempotent). Default
	// FALSE so legacy catalog rows preserve their non-provisioning
	// shape — only aurora-pro is TRUE today.
	AutoProvisionOnSignup bool
}

// AccountPlan is one row of the account_plans table — the mapping of
// an account to a plan with a validity window. ValidUntil == nil means
// the row is the account's currently-active plan; a plan change (or
// cancellation) closes the row by setting ValidUntil.
//
// LagoSubscriptionID is empty on the free-plan path (Lago requires no
// subscription for a free plan) and populated by the paid-plan flow
// once Lago's subscription create succeeds. Downstream reconciliation
// keys off this value; keep it empty rather than zero-value so the
// column stays NULL in Postgres.
type AccountPlan struct {
	ID                 string
	AccountID          string
	PlanID             string
	ValidFrom          time.Time
	ValidUntil         *time.Time
	LagoSubscriptionID string
	// TrialEndsAt is the absolute timestamp the trial ends and Lago
	// starts billing. nil means the plan has no trial (plan.TrialDays
	// was 0 at activation). Pinned at activation time — a catalog
	// change to the plan's trial window does not retroactively move
	// this value for live rows, preserving the deal the user signed up
	// under.
	TrialEndsAt *time.Time
	// LagoStatus is the lifecycle value Lago reports via webhook —
	// one of "active" / "trialing" / "past_due" / "canceled", or
	// empty when no webhook has written the row yet. Column-level
	// CHECK on account_plans.lago_status enforces the set.
	LagoStatus string
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

// InTrial reports whether the account-plan row is currently within
// its trial window at the given moment. False when there is no trial
// (TrialEndsAt == nil) or the trial has expired.
func (p AccountPlan) InTrial(now time.Time) bool {
	return p.TrialEndsAt != nil && now.Before(*p.TrialEndsAt)
}

// TrialExpired reports the inverse of InTrial *for rows that actually
// had a trial*. A plan without a trial returns false (neither trialing
// nor trial-expired).
func (p AccountPlan) TrialExpired(now time.Time) bool {
	return p.TrialEndsAt != nil && !now.Before(*p.TrialEndsAt)
}
