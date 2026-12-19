// Package ports declares the outbound service interfaces login-ui depends
// on. Implementations live under internal/adapters/outbound/<service>.
// Following the hexagonal architecture rule (ADR-0001), the handler depends
// on these interfaces — never on a concrete HTTP client.
package ports

import "context"

// UserAuthenticator verifies end-user credentials against identity-service.
// On success the returned subjectID is the canonical user identifier the
// authorization-code grant will stamp onto the issued token's `sub` claim.
//
// Implementations return apperrors.ErrCodeUnauthorized for bad credentials
// and apperrors.ErrCodeInternal on infrastructure failure; login-ui surfaces
// the first as "invalid email or password" and renders a generic message
// for the second.
type UserAuthenticator interface {
	VerifyCredentials(ctx context.Context, email, password string) (subjectID string, err error)
}

// RegisterRequest captures the inputs to UserRegistrar.Register.
type RegisterRequest struct {
	Email    string
	Password string
	Name     string
}

// RegisterResult is the login-ui-side projection of identity-service's
// RegisterResponse. AccountID is the entitlements-service personal
// account auto-created for the new user (E7-S1c) — empty when
// identity-service was deployed without IDENTITY_ENTITLEMENTS_SERVICE_URL.
// A future sign-up handler will thread AccountID through to a session
// so the plan-selection step (Epic 2/8) can look it up without a hop
// back to identity-service.
type RegisterResult struct {
	UserID    string
	Email     string
	Name      string
	AccountID string // "" when entitlements-service is not wired upstream
}

// UserRegistrar creates a new user account against identity-service.
// Implementations POST to /auth/register and decode the response into
// RegisterResult. Callers should treat empty AccountID as "entitlements
// not configured", not as failure.
type UserRegistrar interface {
	Register(ctx context.Context, req RegisterRequest) (*RegisterResult, error)
}

// IssueCodeRequest captures the inputs login-ui sends to auth-server's
// /internal/issue-code endpoint after a successful sign-in and consent.
// ConsentGranted carries the scopes the user approved — it must be a
// subset of the scopes recorded on the login challenge.
type IssueCodeRequest struct {
	LoginChallenge string
	SessionID      string
	ConsentGranted []string
}

// IssueCodeResponse is the auth-server response to /internal/issue-code.
// RedirectURI and State come straight from the stored LoginChallenge — the
// handler never reads them from the form body, so a tampered POST cannot
// reach an unregistered URL.
type IssueCodeResponse struct {
	Code        string
	RedirectURI string
	State       string
	// Issuer becomes the `iss` query parameter on the redirect back to the
	// relying party (RFC 9207 §2), so a client talking to more than one
	// authorization server can detect a mix-up attack. Empty when
	// auth-server's AuthorizeConfig.Issuer is unset.
	Issuer string
}

// AuthCodeIssuer is the outbound port behind auth-server's
// /internal/issue-code endpoint. Implementations attach the shared service
// bearer token and decode the JSON response into IssueCodeResponse.
type AuthCodeIssuer interface {
	IssueCode(ctx context.Context, req IssueCodeRequest) (*IssueCodeResponse, error)
}

// DeviceDecisionRequest captures the inputs login-ui sends to auth-server's
// /internal/device/decision endpoint (RFC 8628, ADR-0022) after the user
// authenticates on the device verification page and clicks Approve or Deny.
// Subject is required when Approved is true — it is ignored on a Deny.
type DeviceDecisionRequest struct {
	UserCode string
	Subject  string
	Approved bool
}

// DeviceDecider is the outbound port behind auth-server's bearer-authed
// /internal/device/decision endpoint (ADR-0022). Implementations attach the
// shared service bearer token; the same token authenticates AuthCodeIssuer.
type DeviceDecider interface {
	Decide(ctx context.Context, req DeviceDecisionRequest) error
}

// Plan describes one of the catalog entries Lago publishes via its plans
// API. The shape is deliberately minimal — login-ui only needs enough to
// render the selection page and start a checkout session; the canonical
// representation lives in Lago.
type Plan struct {
	Code        string
	Name        string
	Description string
	// AmountCents is the headline price in the smallest currency unit
	// (cents). Zero is a valid value for free plans.
	AmountCents int64
	Currency    string
	Interval    string // monthly | yearly | weekly | pay-as-you-go
}

// CheckoutSessionRequest captures the inputs to CreateCheckoutSession.
type CheckoutSessionRequest struct {
	CustomerID string // Lago external_customer_id; today equals the user's subject_id
	PlanCode   string
	SuccessURL string
	CancelURL  string
}

// CheckoutSession is the result of asking Lago to start a Stripe Checkout
// flow for the given customer + plan. URL is the redirect login-ui sends
// the user to; the rest of the flow happens on Stripe's hosted page and
// returns via the configured success URL.
type CheckoutSession struct {
	URL string
}

// PortalSession is the result of asking Lago for a Stripe Customer Portal
// URL. The user manages cards, downloads invoices, and cancels subscriptions
// on Stripe's hosted page; login-ui never sees card data.
type PortalSession struct {
	URL string
}

// AccountSeat is the login-ui-side projection of one row from
// entitlements-service's GET /users/{user_id}/seats endpoint (E7-S3b).
// Carries only the fields the account switcher needs to render.
type AccountSeat struct {
	SeatID             string
	AccountID          string
	AccountDisplayName string
	Role               string // owner | admin | member
	// PlanCode / PlanName are empty when the account has no
	// currently-active plan (fresh account before checkout, or a
	// lapsed subscription). The template renders "No plan" in that
	// case; login-ui does not decide policy.
	PlanCode string
	PlanName string
}

// SeatLister is the outbound port for reading the accounts a user
// occupies (E7-S3d). Backed by entitlements-service GET
// /users/{user_id}/seats. Empty slice (nil error) when the user has no
// seats — the switcher page renders an empty state, not an error.
type SeatLister interface {
	ListUserSeats(ctx context.Context, userID string) ([]AccountSeat, error)
}

// ActivatePlanRequest carries the fields entitlements-service needs to
// insert the account_plans row. LagoSubscriptionID is empty on the free-
// plan path and populated when the paid-plan flow returns a subscription
// identifier from Lago.
type ActivatePlanRequest struct {
	AccountID          string
	PlanCode           string
	LagoSubscriptionID string
}

// ActivatePlanResult is what the port returns after a successful
// activation. PlanTier is the entitlements-service catalog tier
// ("free" | "coach" | "club") so the checkout composite can branch on
// free vs paid without a second lookup (E5-S3).
type ActivatePlanResult struct {
	PlanTier string
}

// AccountPlanActivator is the outbound port for writing the account_plans
// row on the entitlements-service side (E5-S2). Backed by POST
// /accounts/{account_id}/plans. The remote endpoint is idempotent — a
// repeat with the same (account_id, plan_code) reuses the existing row —
// so login-ui's retry loop can safely re-invoke this after a lost
// response.
type AccountPlanActivator interface {
	ActivatePlan(ctx context.Context, req ActivatePlanRequest) (*ActivatePlanResult, error)
}

// ProvisionRequest is the shape login-ui posts to each non-identity
// backend's POST /internal/provision endpoint per ADR-0033 §2. Four
// required fields: the portfolio tenant_id (ADR-0034), the bundle
// code the customer picked, the Stripe Checkout Session id that paid
// for the bundle, and the customer's email for the welcome message.
//
// Idempotency key is (TenantID, BundleID, StripeSessionID) — a
// replayed call converges on the existing row rather than minting a
// second OAuth client. Each backend MUST honor this contract; see
// architecture ADR-0005 (cutline) and ADR-0006 (holocron).
type ProvisionRequest struct {
	TenantID        string
	BundleID        string
	StripeSessionID string
	Email           string
}

// ProvisionResponse is the generic shape the ServiceProvisioner
// returns. Not every field is populated by every backend — cutline
// returns OAuth client credentials + a plan tier; holocron
// additionally carries the broker's wire endpoint and the resolved
// quota profile; a future backend might return different metadata.
// The aggregator (ADR-0033 §4) treats the fields as opaque metadata
// to render in the dashboard.
//
// OAuthClientSecretCleartext is populated only on the fresh-
// provisioning path (Created=true); the idempotent-replay path
// omits it because the secret is shown exactly once per ADR-0013.
type ProvisionResponse struct {
	// ServiceID identifies the backend that handled the call. Set
	// by the adapter from its own context — the HTTP response does
	// not carry this field. Lets the aggregator route the response
	// to the right dashboard tile without a separate map.
	ServiceID string

	// Created is true only on the insert path; false on idempotent
	// replay. Lets the aggregator distinguish 201 from 200 without
	// a timestamp sniff.
	Created bool

	// OAuth-client credentials — populated by cutline, holocron,
	// and any future backend that mints via identity-platform-go's
	// client-registry-service. Empty when the backend does not mint
	// credentials (reserved for future metadata-only backends).
	OAuthClientID              string
	OAuthClientSecretCleartext string // one-time; empty on replay

	// Backend-specific extras. Populated when the backend returns
	// them; empty otherwise. Checked by the aggregator when
	// rendering the per-service dashboard tile.
	WireEndpoint string // holocron broker's wire endpoint
	QuotaProfile string // holocron's resolved quota profile
	PlanTier     string // cutline's plan_tier (free/developer/pro)
}

// SubscriptionEvent is the shape login-ui forwards to each backend's
// POST /internal/subscription_event endpoint per ADR-0033 §4 (second
// half). Carries exactly the fields each backend needs to drive its
// own grace / 402 enforcement without re-parsing the full Stripe
// event payload.
//
// Idempotency key is (StripeEventID, BundleID) — Stripe delivers
// each event at least once, so a replay must converge on the same
// outcome rather than double-updating the backend's subscription
// state.
type SubscriptionEvent struct {
	// TenantID is the portfolio tenant root (ADR-0034) the event
	// applies to. Looked up from the per-session subscription store
	// in the aggregator before dispatch.
	TenantID string

	// BundleID is the specific bundle this forwarder is responsible
	// for. The aggregator fans out one Dispatch call per bundle_id
	// present on the subscription at event time, so each backend
	// sees only its own bundle.
	BundleID string

	// StripeEventID + StripeEventType carry the event envelope so
	// the backend can idempotency-key on StripeEventID + log the
	// action with the event type the dashboard shows.
	StripeEventID   string
	StripeEventType string

	// StripeSubscriptionID lets the backend correlate with its own
	// subscription row. Empty on events that are not subscription-
	// scoped (today none — every forwarded type is).
	StripeSubscriptionID string

	// StripeInvoiceID is populated on invoice.* events. Empty on
	// customer.subscription.* events.
	StripeInvoiceID string

	// SubscriptionStatus is the subscription's status at event time
	// ("active", "past_due", "canceled", "unpaid", etc.). Drives
	// each backend's grace logic directly; the backend does not
	// have to parse Stripe's object shape.
	SubscriptionStatus string
}

// SubscriptionEventForwarder is the generic port for calling a
// non-identity backend's POST /internal/subscription_event endpoint
// per ADR-0033 §4. Implementations live under the same package as
// each ServiceProvisioner — one adapter satisfies both ports
// because every backend accepts both call shapes with the same
// trust-boundary semantics (JWT via identity-platform-go issuer).
//
// Idempotency contract: Dispatch MUST be safe to retry with the
// same SubscriptionEvent — the second call is a no-op on the
// backend side (identified by StripeEventID + BundleID). This
// keeps the aggregator's fan-out loop simple: on partial failure
// the whole lifecycle event replay re-fires every forwarder, and
// the ones that succeeded the first time converge rather than
// double-apply.
type SubscriptionEventForwarder interface {
	// ServiceID returns the stable identifier for the backend
	// this forwarder targets ("cutline", "holocron", …). Matches
	// the ServiceProvisioner.ServiceID() of the same adapter.
	ServiceID() string

	// Dispatch POSTs the event to the backend's
	// /internal/subscription_event endpoint. A nil error means the
	// backend accepted or idempotently no-opped the event.
	// Backend-returned BadRequest / NotFound bubble up as
	// apperrors; infrastructure failures are wrapped as Internal.
	Dispatch(ctx context.Context, event SubscriptionEvent) error
}

// ServiceProvisioner is the generic port for calling a non-identity
// backend's POST /internal/provision endpoint per ADR-0033 §2.
// Implementations live under internal/adapters/outbound/<service>service/;
// the aggregator holds a map[string]ServiceProvisioner keyed on the
// bundle-id prefix (cutline-*, holocron-*, …) and dispatches.
//
// Idempotency contract: Provision MUST be safe to retry with the
// same ProvisionRequest triple; the second call returns Created=false
// and omits the one-time secret so the aggregator's retry loop
// converges without minting duplicate OAuth clients.
type ServiceProvisioner interface {
	// ServiceID returns the stable identifier for the backend this
	// provisioner targets ("cutline", "holocron", …). Used by the
	// aggregator to tag ProvisionResponse before handing to the
	// dashboard.
	ServiceID() string

	// Provision calls POST /internal/provision on the backend.
	// A nil error with Created=false is the idempotent-replay path.
	// Backend-returned BadRequest / NotFound bubble up as
	// apperrors; infrastructure failures are wrapped as Internal.
	Provision(ctx context.Context, req ProvisionRequest) (*ProvisionResponse, error)
}

// OpenStripeSessionRequest carries the inputs the aggregator hands
// to the Stripe adapter when opening a per-tenant subscription
// Checkout Session (ADR-0033 §4). TenantID becomes the session's
// client_reference_id so the webhook can join back to the pending
// record without a separate metadata lookup.
type OpenStripeSessionRequest struct {
	TenantID   string
	Email      string
	LineItems  []StripeLineItem // one per selected bundle
	SuccessURL string
	CancelURL  string
}

// StripeLineItem is the login-ui projection of one Stripe Subscription
// line item. PriceID resolves per bundle from a config-time
// BundlePriceMap; Quantity is 1 for every current bundle shape.
// BundleID is carried for audit / webhook-fanout routing even though
// Stripe itself keys on PriceID.
type StripeLineItem struct {
	PriceID  string
	Quantity int64
	BundleID string
}

// StripeSession is the trimmed shape the aggregator persists after a
// successful OpenSession call. URL is the hosted Checkout URL the
// handler redirects the user to.
type StripeSession struct {
	ID  string
	URL string
}

// StripeSubscriptionOwner is the outbound port for managing the
// per-tenant Stripe Subscription Checkout flow (ADR-0033 §3).
//
// Scope for this port in the first delivery is opening the Checkout
// Session; mutating line items (plan changes in ADR-0033 Phase 3)
// comes later. Keeping the surface narrow lets the Stripe adapter
// ship small and the aggregator unit-test with a fake.
type StripeSubscriptionOwner interface {
	// OpenSession creates a Stripe Checkout Session in
	// mode=subscription with one line item per selected bundle.
	// Returns the session id (persisted on the pending-provisioning
	// record) + the hosted Checkout URL (the handler redirects the
	// user to it).
	OpenSession(ctx context.Context, req OpenStripeSessionRequest) (*StripeSession, error)
}

// ActiveAccountStore is the outbound port for reading and writing the
// user's currently-selected account preference (E7-S3d). Backed by
// identity-service GET/PUT /users/{id}/active-account (E7-S3a).
//
// GetActiveAccount returns "" (nil error) when the user has not chosen —
// the switcher renders every seat unselected. SetActiveAccount is
// idempotent — the server accepts a repeat-of-current value silently.
type ActiveAccountStore interface {
	GetActiveAccount(ctx context.Context, userID string) (accountID string, err error)
	SetActiveAccount(ctx context.Context, userID, accountID string) error
}

// EnsureCustomerRequest carries the fields Lago needs to upsert a
// customer keyed by ExternalID. Email is optional at the port level so
// the free-plan path can create a shell customer before we require
// billing details; adapters may still choose to POST it when known.
type EnsureCustomerRequest struct {
	ExternalID string
	Email      string
}

// CreateSubscriptionRequest carries the fields Lago needs to open a
// subscription. ExternalID is the caller-supplied idempotency key —
// login-ui composes it deterministically from (account_id, plan_code)
// so a retry after a lost response reuses the same key. PlanCode is
// the Lago plan.code the customer selected.
type CreateSubscriptionRequest struct {
	CustomerExternalID string
	PlanCode           string
	ExternalID         string
}

// SubscriptionResult is the trimmed shape login-ui records after a
// successful subscription create. LagoID is the Lago-side subscription
// identifier the account_plans row keys off for reconciliation.
type SubscriptionResult struct {
	LagoID string
}

// BillingClient is the outbound port for plan listing, checkout, and
// portal flows per identity-platform-go ADR-0019. The Lago HTTP adapter
// satisfies it; tests use a recording double.
type BillingClient interface {
	// ListPlans returns the active plans the user can subscribe to.
	// Implementations may cache responses at a short TTL so a Lago
	// outage degrades the selection page rather than blocking sign-in.
	ListPlans(ctx context.Context) ([]Plan, error)

	// EnsureCustomer creates or updates the Lago customer keyed by
	// ExternalID. Idempotent — Lago's POST /customers upserts on the
	// external_id key so a retry after a lost response is safe.
	EnsureCustomer(ctx context.Context, req EnsureCustomerRequest) error

	// CreateSubscription opens a subscription for the given customer +
	// plan. The caller supplies ExternalID as a deterministic
	// idempotency key so a retry after a lost response returns the
	// same subscription rather than creating a duplicate. Returns the
	// Lago-side subscription identifier so the caller can persist it
	// alongside the account_plans row for reconciliation.
	CreateSubscription(ctx context.Context, req CreateSubscriptionRequest) (*SubscriptionResult, error)

	// CreateCheckoutSession asks Lago to start a Stripe Checkout flow for
	// the given subscription. successURL and cancelURL are the
	// post-payment redirect targets — Stripe sends the user back to one
	// of them; the handler then redeems the subscription state.
	CreateCheckoutSession(ctx context.Context, req CheckoutSessionRequest) (*CheckoutSession, error)

	// CreatePortalSession asks Lago for a Stripe Customer Portal URL.
	CreatePortalSession(ctx context.Context, customerID string) (*PortalSession, error)
}

// UsageSummary is the aggregated billing picture rendered on the
// portal dashboard. Represents one tenant's current invoice-in-progress
// across the per-backend Lago subscriptions. Phase 2 (ADR-0033): the
// dashboard shows "what will I owe at the next invoice."
//
// Each UsageSubscription is a per-backend row — cutline, holocron,
// one MCP server each — projected from Lago's current_usage response.
// MonthlyChargesCents is the sum across all subscriptions; the handler
// renders it as the headline.
type UsageSummary struct {
	TenantID            string
	MonthlyChargesCents int64
	Currency            string
	Subscriptions       []UsageSubscription
}

// UsageSubscription is one Lago subscription's slice of UsageSummary.
// Fields correspond 1:1 to the shape Lago's
// GET /customers/{id}/current_usage returns per subscription — the
// adapter just projects.
type UsageSubscription struct {
	// ExternalSubscriptionID is Lago's subscription identifier — the
	// composition root records this on account_plans after the
	// subscription is opened.
	ExternalSubscriptionID string

	// PlanCode mirrors the plans.code the subscription references
	// (mcp-nwsl-tier-1 etc.).
	PlanCode string

	// AmountCents is what this subscription is projected to charge
	// at the next invoice, in the smallest currency unit.
	AmountCents int64

	// Currency is the ISO-4217 code Lago reports on this subscription.
	Currency string

	// Metrics is the per-billable-metric breakdown surfaced to the
	// dashboard tile (publish bytes, consume bytes, tool invocations,
	// …). Order matches Lago's; the template renders verbatim.
	Metrics []UsageMetric
}

// UsageMetric is one billable-metric line on a UsageSubscription.
// Lago reports units_count as a float; we keep it as an int64 because
// every holocron / MCP metric is integer-valued today and a float on
// the wire would be misleading. A future volume-weighted metric can
// widen this to float without breaking the port surface.
type UsageMetric struct {
	Code        string // Lago BM code: broker.publish.messages, tool.invoked, …
	DisplayName string
	UnitsCount  int64
	AmountCents int64
}

// UsageReader is the outbound port behind the portal dashboard
// (ADR-0033 Phase 2). Implementations read Lago's current-usage
// endpoint and aggregate across the per-backend subscriptions a
// tenant holds. Returns an empty UsageSummary.Subscriptions (nil
// error) for a tenant with no active subscriptions — the dashboard
// renders an empty state, not an error.
type UsageReader interface {
	// FetchUsage returns the current-invoice-in-progress picture for
	// tenantID. Context cancellation aborts in-flight Lago calls.
	// Implementations MAY make N+1 calls (one list + one per sub);
	// the dashboard handler bounds the wait via its own context
	// timeout, not here.
	FetchUsage(ctx context.Context, tenantID string) (*UsageSummary, error)
}

// PasswordResetter is the outbound port behind identity-service's
// POST /auth/request-password-reset and POST /auth/reset-password.
//
// RequestReset never reveals whether the address has an account: a nil
// error means "the request was accepted", nothing more. Implementations map
// upstream failures onto apperrors categories — RateLimit for 429,
// BadRequest for 400 — and anything else onto Internal.
//
// ResetPassword additionally maps an invalid, expired, or already-used
// token to Unauthorized, and a password that fails policy to BadRequest.
//
// clientIP is the end user's address, forwarded so identity-service can rate
// limit each user separately instead of treating login-ui as one caller.
// Empty means unknown.
type PasswordResetter interface {
	RequestReset(ctx context.Context, email string) error
	ResetPassword(ctx context.Context, token, newPassword, clientIP string) error
}
