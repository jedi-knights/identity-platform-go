// Package domain owns the entitlements-service business types. This
// file defines the per-(user × app) entitlement projection the
// auth-server reads at token-issuance to enrich the ID token claim,
// per ADR-0028 Decision 2 (hybrid check location: coarse state in
// claims, quota-bound checks live).
package domain

import "time"

// EntitlementStatus names the four states a per-app entitlement can be
// in from the point of view of the claim-reading auth-server. The
// string form is the wire shape; downstream services pattern-match on
// these exact values, so the set is closed and the names do not
// change without an ADR.
//
// Values:
//
//   - EntitlementStatusTrialing      — row has a trial window, now
//     is before it. Access permitted; the UI typically surfaces a
//     "N days left" banner.
//   - EntitlementStatusTrialExpired  — row had a trial that has
//     passed, no paid conversion recorded. Access gates close;
//     the auth-server middleware redirects to the billing portal.
//   - EntitlementStatusActive        — row is a paid subscription
//     (lago_subscription_id set) or a trial-less plan. Access
//     permitted, no billing prompt.
//   - EntitlementStatusPastDue       — reserved for Lago dunning
//     state propagation (follow-up — not emitted by this service
//     yet; the shape exists so downstream clients can allow for it
//     without a second version bump).
type EntitlementStatus string

const (
	EntitlementStatusTrialing     EntitlementStatus = "trialing"
	EntitlementStatusTrialExpired EntitlementStatus = "trial_expired"
	EntitlementStatusActive       EntitlementStatus = "active"
	EntitlementStatusPastDue      EntitlementStatus = "past_due"
)

// AppEntitlement is the per-app projection the entitlements lookup
// endpoint returns. One row per (user × app) the user has access to
// through one of their seats. The auth-server composes these into the
// `entitlements` claim keyed by AppCode:
//
//	{ "entitlements": { "aurora": { "status": "trialing", ... } } }
//
// Bundles carries the active bundle codes the auth-server stamps into
// the coarse claim per ADR-0028 Decision 2 so downstream services can
// gate behavior without a live entitlements call.
//
// LagoSubscriptionID stays empty for trialing rows that have not yet
// converted; it is present once Lago's webhook attaches a subscription
// id to the row (follow-up work).
type AppEntitlement struct {
	AppCode            string
	AccountID          string
	SeatID             string
	PlanCode           string
	Tier               string
	Status             EntitlementStatus
	TrialEndsAt        *time.Time
	LagoSubscriptionID string
	Bundles            []string
}

// ComputeEntitlementStatus derives the per-row Status from its trial
// and billing state. Keeping this a pure function means every caller —
// repository, HTTP handler, test — shares one definition of the
// trialing → trial_expired → active transition.
//
// Rules (in order):
//
//  1. row has TrialEndsAt AND now is strictly before it → Trialing
//  2. row has TrialEndsAt AND now is at/past it AND no
//     LagoSubscriptionID → TrialExpired
//  3. otherwise → Active (trial-less plan, or converted paid)
//
// PastDue is NOT derived here — it is written by the Lago webhook
// receiver when dunning fires; this function treats a converted row
// as Active regardless of dunning. The webhook side owns that
// state transition.
func ComputeEntitlementStatus(trialEndsAt *time.Time, lagoSubscriptionID string, now time.Time) EntitlementStatus {
	if trialEndsAt != nil && now.Before(*trialEndsAt) {
		return EntitlementStatusTrialing
	}
	if trialEndsAt != nil && lagoSubscriptionID == "" {
		return EntitlementStatusTrialExpired
	}
	return EntitlementStatusActive
}
