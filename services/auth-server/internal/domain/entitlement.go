package domain

// EntitlementClaim is auth-server's internal mirror of the per-app
// entitlement row the outbound entitlements-service adapter returns.
// Sibling to go-platform's jwtutil.EntitlementClaim — kept as an
// auth-server domain type so adapters do not import jwtutil directly,
// and so a future wire-shape change in jwtutil can land without
// rewriting every adapter.
//
// Status is the canonical lifecycle value: trialing | trial_expired |
// active | past_due. Every other field is optional — a minimal row
// of {Status: "active"} is a valid, serialisable claim.
type EntitlementClaim struct {
	Status             string
	PlanCode           string
	Tier               string
	TrialEndsAt        string // RFC 3339; empty means no trial
	AccountID          string
	SeatID             string
	Bundles            []string
	LagoSubscriptionID string
}
