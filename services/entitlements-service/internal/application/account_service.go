// Package application holds the entitlements-service use-case
// services. Depends only on domain types and port interfaces — no HTTP,
// no SQL, no framework concerns. Hexagonal architecture per ADR-0001.
package application

import (
	"context"
	"crypto/rsa"
	"fmt"
	"time"

	"github.com/jedi-knights/go-platform/apperrors"
	"github.com/jedi-knights/go-platform/audit"

	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/domain"
	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/ports"
)

// DefaultTransferOwnershipMaxAuthAge is the freshness ceiling on the
// requester's most-recent-authentication timestamp for the E7-S5
// transfer-ownership flow. Matches the AC on issue #173 ("fresh login
// within 5 min"). Overridable at composition time via
// [AccountService.WithTransferOwnershipMaxAuthAge].
const DefaultTransferOwnershipMaxAuthAge = 5 * time.Minute

// AccountService is the entitlements-service account use-case. It
// orchestrates personal-account creation on user signup (E7-S1b),
// exposes the switcher-list read (E7-S3b), the seat-removal use case
// (E7-S4), the ownership-transfer flow (E7-S5), the plan-activation
// flow (E5-S2), and emits ADR-0018 audit events per ADR-0019.
type AccountService struct {
	repo         ports.AccountRepository
	seats        ports.SeatRepository
	plans        ports.PlanRepository
	entitlements ports.EntitlementRepository
	lago         ports.LagoClient
	emitter      audit.Emitter
	service      string
	// transferMaxAuthAge is the fresh-authentication ceiling the
	// TransferOwnership pre-check enforces (E7-S5 AC). Zero disables
	// the check — reserved for tests that need to bypass the freshness
	// gate without racing a real clock.
	transferMaxAuthAge time.Duration
	// now is the time source the TransferOwnership freshness check
	// reads. Overridable in tests via WithClock so a fixed instant
	// pins auth-age arithmetic without sleep-based races.
	now func() time.Time
	// lagoWebhookPublicKey is the RSA public key the HTTP adapter uses
	// to verify RS256 JWT signatures on inbound Lago webhook payloads.
	// Lago signs webhooks with its organization-scoped private key
	// (ADR-0028 / Lago's /api/v1/webhooks/public_key endpoint). Nil =
	// unwired (the handler then fails closed with 503).
	lagoWebhookPublicKey *rsa.PublicKey
}

// NewAccountService constructs an AccountService with a no-op audit
// emitter. Wire a real emitter via WithAudit at the composition root.
// The account repository is expected to also satisfy SeatRepository —
// the memory and postgres adapters both do so, mirroring the
// InviteService constructor's rationale.
func NewAccountService(repo ports.AccountRepository) *AccountService {
	if repo == nil {
		panic("application: NewAccountService called with nil repo")
	}
	seats, ok := repo.(ports.SeatRepository)
	if !ok {
		panic("application: NewAccountService requires repo to also satisfy SeatRepository")
	}
	return &AccountService{
		repo:               repo,
		seats:              seats,
		emitter:            audit.New(audit.NoopSink{}),
		service:            "entitlements-service",
		transferMaxAuthAge: DefaultTransferOwnershipMaxAuthAge,
		now:                time.Now,
	}
}

// WithAudit configures the service's audit emitter. emitter must be
// non-nil. Returns the receiver to allow chained construction.
func (s *AccountService) WithAudit(emitter audit.Emitter, service string) *AccountService {
	if emitter == nil {
		panic("application: WithAudit called with nil emitter")
	}
	s.emitter = emitter
	if service != "" {
		s.service = service
	}
	return s
}

// WithTransferOwnershipMaxAuthAge overrides the freshness ceiling on
// the requester's most-recent-authentication timestamp for the
// TransferOwnership pre-check. Zero disables the check — reserved for
// tests that need to bypass the freshness gate without racing a real
// clock; production code must not pass zero.
func (s *AccountService) WithTransferOwnershipMaxAuthAge(d time.Duration) *AccountService {
	s.transferMaxAuthAge = d
	return s
}

// WithClock overrides the time source used by the TransferOwnership
// freshness check. Intended for tests — production always uses
// time.Now. Nil is rejected so a caller cannot silently disable
// timestamping.
func (s *AccountService) WithClock(now func() time.Time) *AccountService {
	if now == nil {
		panic("application: WithClock called with nil clock")
	}
	s.now = now
	return s
}

// CreatePersonalAccount creates a personal account for userID if none
// exists, or returns the existing account otherwise. Idempotent on
// userID — safe for identity-service to call once per signup and again
// on any retry.
//
// The returned created bool is true only when this call actually
// created the account; a subsequent idempotent call returns false so
// the adapter can distinguish 201 from 200 without a timestamp sniff.
//
// The account_created audit event is emitted only on the create path
// (created == true). Emit failures surface to the caller so the
// sign-up request fails and the operator sees the audit gap — the
// event is paid per ADR-0019 (it triggers downstream Lago customer
// creation).
func (s *AccountService) CreatePersonalAccount(ctx context.Context, userID, email string) (acc *domain.Account, created bool, err error) {
	if err := validatePersonalAccountInput(userID, email); err != nil {
		return nil, false, err
	}
	existing, err := s.repo.FindByUserID(ctx, userID)
	if err != nil && !apperrors.IsNotFound(err) {
		return nil, false, fmt.Errorf("looking up personal account for %q: %w", userID, err)
	}
	if existing != nil {
		return existing, false, nil
	}
	acc, err = s.repo.UpsertPersonalAccount(ctx, userID, email)
	if err != nil {
		return nil, false, fmt.Errorf("upserting personal account for %q: %w", userID, err)
	}
	if err := s.emitAccountCreated(ctx, acc); err != nil {
		return nil, false, err
	}
	return acc, true, nil
}

// CreateShellAccountRequest is the input shape for CreateShellAccount.
// Separate from the identity-service register path because the portal
// admin surface (ADR-0033 / ADR-0034) creates billing-only shells
// keyed on Stripe's customer identifier — no user is attached at
// create time.
type CreateShellAccountRequest struct {
	StripeCustomerID string
	DisplayName      string
	BillingEmail     string
}

// CreateShellAccount creates a billing-only shell account for
// req.StripeCustomerID, or returns the existing shell when one
// already exists. Idempotent on StripeCustomerID — safe for login-ui
// (new portal signup) and for the cutline backfill script (ADR-0005
// §4) to call with the same value and converge on the same account.
//
// Returned created is true only on the insert path; the conflict path
// returns the existing row with created=false so the HTTP adapter can
// distinguish 201 Created from 200 OK. The account_shell_created
// audit event is emitted only on the create path, matching the
// shape of account_created (ADR-0018 + ADR-0019).
func (s *AccountService) CreateShellAccount(ctx context.Context, req CreateShellAccountRequest) (*domain.Account, bool, error) {
	if err := validateShellAccountInput(req); err != nil {
		return nil, false, err
	}
	acc, created, err := s.repo.UpsertShellAccountByStripeCustomer(ctx, req.StripeCustomerID, req.DisplayName, req.BillingEmail)
	if err != nil {
		return nil, false, fmt.Errorf("upserting shell account for stripe_customer_id %q: %w", req.StripeCustomerID, err)
	}
	if created {
		if err := s.emitShellAccountCreated(ctx, acc); err != nil {
			return nil, false, err
		}
	}
	return acc, created, nil
}

// GetAccountByStripeCustomer returns the account attached to
// stripeCustomerID, or a not-found error when none exists. Used by
// cutline's one-time backfill (ADR-0005 §4) to translate every
// cutline.customers.stripe_customer_id into an accounts.id UUID. No
// audit emission — list/read operations are unpaid per ADR-0019.
func (s *AccountService) GetAccountByStripeCustomer(ctx context.Context, stripeCustomerID string) (*domain.Account, error) {
	if stripeCustomerID == "" {
		return nil, apperrors.New(apperrors.ErrCodeBadRequest, "stripe_customer_id is required")
	}
	acc, err := s.repo.FindByStripeCustomerID(ctx, stripeCustomerID)
	if err != nil {
		return nil, err
	}
	return acc, nil
}

// ListUserSeats returns every account seat userID occupies, joined
// with the account display name and (if any) the currently-active plan
// summary. Empty slice (nil error) for a user with no seats — the
// switcher UI treats that as "prompt to create/join an account", not
// as an error. No audit emission: list operations are unpaid per
// ADR-0019.
func (s *AccountService) ListUserSeats(ctx context.Context, userID string) ([]domain.UserSeatSummary, error) {
	if userID == "" {
		return nil, apperrors.New(apperrors.ErrCodeBadRequest, "user_id is required")
	}
	rows, err := s.seats.ListByUserID(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("listing user seats for %q: %w", userID, err)
	}
	return rows, nil
}

// TransferOwnershipRequest is the shape the HTTP handler forwards
// to TransferOwnership. RequesterAuthTime carries the moment the
// requester most recently completed a fresh authentication — used
// to enforce the E7-S5 AC's 5-minute freshness ceiling. Today that
// value comes from an X-Requester-Auth-Time header; once
// auth-server's JWT integration into entitlements-service lands, it
// will come from the token's auth_time claim.
type TransferOwnershipRequest struct {
	AccountID         string
	RequesterUserID   string
	RequesterAuthTime time.Time
	TargetUserID      string
}

// TransferOwnership is the E7-S5 use case: the current owner-role
// seat hands ownership to another seat on the same account. Emits an
// ownership_transferred audit event per ADR-0018 + ADR-0019.
//
// Business rules enforced here, in order:
//   - Input validation (400)
//   - Fresh-auth guard: requester's last authentication must be no
//     older than transferMaxAuthAge (403). See the field docstring
//     for how this bridges to a real auth_time claim later.
//   - Requester must currently be an owner-role seat on the account
//     (403 — collapses "not a seat" and "wrong role" so the API does
//     not disclose membership).
//   - Target user must be an existing seat on the account (404). Not
//     an owner-elsewhere check — the target could be a member on
//     this account and an owner on a different one; that is fine.
//   - Same-user transfer is refused (400 — a promotion loop is a
//     programming error, not a policy). AC #173 does not mention it;
//     surfacing it early avoids a spurious audit event.
//
// Then the atomic swap runs (repo enforces atomicity), and finally
// the audit event fires. Audit failure surfaces to the caller.
func (s *AccountService) TransferOwnership(ctx context.Context, req TransferOwnershipRequest) error {
	if err := s.preflightTransfer(ctx, req); err != nil {
		return err
	}
	if err := s.seats.SwapOwner(ctx, req.AccountID, req.RequesterUserID, req.TargetUserID); err != nil {
		return fmt.Errorf("swap owner: %w", err)
	}
	return s.emitOwnershipTransferred(ctx, req)
}

// preflightTransfer runs the pre-swap validation and RBAC pipeline.
// Extracted so TransferOwnership's cyclomatic complexity stays within
// the gocyclo budget while covering every business-rule branch.
func (s *AccountService) preflightTransfer(ctx context.Context, req TransferOwnershipRequest) error {
	if err := validateTransferInput(req); err != nil {
		return err
	}
	if req.RequesterUserID == req.TargetUserID {
		return apperrors.New(apperrors.ErrCodeBadRequest, "requester and target must differ")
	}
	if err := s.assertFreshAuth(req.RequesterAuthTime); err != nil {
		return err
	}
	if err := s.assertRequesterIsOwner(ctx, req.AccountID, req.RequesterUserID); err != nil {
		return err
	}
	return s.assertTargetSeatExists(ctx, req.AccountID, req.TargetUserID)
}

// assertTargetSeatExists confirms the transfer target already occupies
// a seat on the account. The AC on issue #173 requires this — you can
// only promote an existing member to owner, never invite-and-promote
// in one step.
func (s *AccountService) assertTargetSeatExists(ctx context.Context, accountID, targetUserID string) error {
	if _, err := s.seats.FindSeat(ctx, accountID, targetUserID); err != nil {
		if apperrors.IsNotFound(err) {
			return apperrors.New(apperrors.ErrCodeNotFound, "target seat not found on this account")
		}
		return fmt.Errorf("looking up target seat: %w", err)
	}
	return nil
}

// validateTransferInput enforces the wire-boundary shape rules so
// TransferOwnership stays under the gocyclo cap alongside the RBAC
// and freshness branches.
func validateTransferInput(req TransferOwnershipRequest) error {
	if req.AccountID == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "account_id is required")
	}
	if req.RequesterUserID == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "requester user_id is required")
	}
	if req.TargetUserID == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "target user_id is required")
	}
	if req.RequesterAuthTime.IsZero() {
		return apperrors.New(apperrors.ErrCodeBadRequest, "requester auth_time is required")
	}
	return nil
}

// assertFreshAuth surfaces the E7-S5 5-minute step-up-auth guard. A
// zero transferMaxAuthAge disables the check (test-only escape).
// Requesters whose auth stamp is in the future by more than one
// second surface as bad-request — a real caller would never present
// this, but a bug in whichever service forwards the header could
// otherwise silently bypass the check.
func (s *AccountService) assertFreshAuth(authTime time.Time) error {
	if s.transferMaxAuthAge <= 0 {
		return nil
	}
	now := s.now()
	if authTime.After(now.Add(time.Second)) {
		return apperrors.New(apperrors.ErrCodeBadRequest, "requester auth_time is in the future")
	}
	if now.Sub(authTime) > s.transferMaxAuthAge {
		return apperrors.New(apperrors.ErrCodeForbidden,
			"re-authentication required (fresh login within 5 min)")
	}
	return nil
}

// emitOwnershipTransferred emits the ADR-0018 ownership_transferred
// event. Actor is the requester (previous owner); subject is the
// target (new owner). Attrs carry both parties + account_id so a
// post-hoc reader can reconstruct the swap without a state diff.
func (s *AccountService) emitOwnershipTransferred(ctx context.Context, req TransferOwnershipRequest) error {
	if err := s.emitter.Emit(ctx, audit.Event{
		EventType:      "ownership_transferred",
		Service:        s.service,
		ActorType:      audit.ActorTypeUser,
		ActorID:        req.RequesterUserID,
		SubjectID:      req.TargetUserID,
		Resource:       "endpoint:accounts.transfer_ownership",
		ResourceKind:   audit.ResourceKindEndpoint,
		ResourceID:     "accounts.transfer_ownership",
		ResourceParent: s.service,
		ResourcePath:   s.service + "/endpoint/accounts.transfer_ownership",
		Action:         "transfer_ownership",
		Decision:       audit.DecisionAllow,
		Attrs: map[string]any{
			"account_id":        req.AccountID,
			"previous_owner_id": req.RequesterUserID,
			"new_owner_id":      req.TargetUserID,
		},
	}); err != nil {
		return fmt.Errorf("audit emit (ownership_transferred): %w", err)
	}
	return nil
}

// RemoveSeatRequest is the shape the HTTP handler forwards to
// RemoveSeat. RequesterUserID comes from the request's authentication
// context — today an X-Requester-User-ID header; JWT claims when
// auth-server's token integration into entitlements-service lands.
type RemoveSeatRequest struct {
	AccountID       string
	RequesterUserID string
	TargetUserID    string
}

// RemoveSeat is the E7-S4 use case: an owner-role seat removes another
// seat from an account. Emits a seat_removed audit event per
// ADR-0018 + ADR-0019 — paid event since seat count changes drive
// downstream Lago subscription sync.
//
// Business rules enforced here:
//   - Requester must be an owner-role seat on the account (403).
//   - Owner cannot remove themselves — a solo owner has nobody to
//     transfer to yet; a co-owner departure runs through E7-S5's
//     transfer flow first (409 with "must transfer ownership first").
//   - Target seat must exist on the account (404).
//
// Note the deliberate absence of a "last-owner" check when removing a
// co-owner: the AC on issue #172 mentions only self-removal. If the
// operator sets up two owners and one removes the other, that is
// allowed — the remaining owner is fully accountable.
func (s *AccountService) RemoveSeat(ctx context.Context, req RemoveSeatRequest) error {
	if err := validateRemoveSeatInput(req); err != nil {
		return err
	}
	if req.RequesterUserID == req.TargetUserID {
		return apperrors.New(apperrors.ErrCodeConflict,
			"owners cannot remove themselves; transfer ownership first")
	}
	if err := s.assertRequesterIsOwner(ctx, req.AccountID, req.RequesterUserID); err != nil {
		return err
	}
	target, err := s.seats.FindSeat(ctx, req.AccountID, req.TargetUserID)
	if err != nil {
		if apperrors.IsNotFound(err) {
			return apperrors.New(apperrors.ErrCodeNotFound, "seat not found on this account")
		}
		return fmt.Errorf("looking up target seat: %w", err)
	}
	if err := s.seats.Remove(ctx, req.AccountID, req.TargetUserID); err != nil {
		return fmt.Errorf("removing seat: %w", err)
	}
	return s.emitSeatRemoved(ctx, req, target)
}

// validateRemoveSeatInput enforces the wire-boundary shape rules so
// RemoveSeat never inspects empty inputs. Extracted to keep RemoveSeat
// under the gocyclo cap alongside the RBAC + self-remove branches.
func validateRemoveSeatInput(req RemoveSeatRequest) error {
	if req.AccountID == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "account_id is required")
	}
	if req.RequesterUserID == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "requester user_id is required")
	}
	if req.TargetUserID == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "target user_id is required")
	}
	return nil
}

// assertRequesterIsOwner confirms the requester holds an owner-role
// seat on the account. Returns 403 for any other role and 404 when
// the account itself has no seat for the requester (the requester is
// not a member) — both collapse to a client-safe "forbidden" at the
// HTTP boundary so the API does not disclose membership.
func (s *AccountService) assertRequesterIsOwner(ctx context.Context, accountID, requesterUserID string) error {
	seat, err := s.seats.FindSeat(ctx, accountID, requesterUserID)
	if err != nil {
		if apperrors.IsNotFound(err) {
			return apperrors.New(apperrors.ErrCodeForbidden, "requester is not a seat on this account")
		}
		return fmt.Errorf("looking up requester seat: %w", err)
	}
	if seat.Role != domain.RoleOwner {
		return apperrors.New(apperrors.ErrCodeForbidden, "only owners can remove seats")
	}
	return nil
}

// emitSeatRemoved emits the ADR-0018 seat_removed event. Actor is the
// requester (who took the action); subject is the removed user. Attrs
// carry the account_id + the role that was removed for post-hoc
// forensics ("did we lose our second owner?").
func (s *AccountService) emitSeatRemoved(ctx context.Context, req RemoveSeatRequest, removed *domain.Seat) error {
	if err := s.emitter.Emit(ctx, audit.Event{
		EventType:      "seat_removed",
		Service:        s.service,
		ActorType:      audit.ActorTypeUser,
		ActorID:        req.RequesterUserID,
		SubjectID:      req.TargetUserID,
		Resource:       "endpoint:accounts.seats.remove",
		ResourceKind:   audit.ResourceKindEndpoint,
		ResourceID:     "accounts.seats.remove",
		ResourceParent: s.service,
		ResourcePath:   s.service + "/endpoint/accounts.seats.remove",
		Action:         "remove_seat",
		Decision:       audit.DecisionAllow,
		Attrs: map[string]any{
			"account_id":   req.AccountID,
			"removed_role": string(removed.Role),
			"seat_id":      removed.ID,
		},
	}); err != nil {
		return fmt.Errorf("audit emit (seat_removed): %w", err)
	}
	return nil
}

// validatePersonalAccountInput enforces the wire-boundary shape rules
// so CreatePersonalAccount never inspects empty inputs. Extracted so
// the entry point stays under the gocyclo budget.
func validatePersonalAccountInput(userID, email string) error {
	if userID == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "user_id is required")
	}
	if email == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "email is required")
	}
	return nil
}

// validateShellAccountInput enforces the wire-boundary shape rules
// for CreateShellAccount. Billing-only shells have no user attached
// at create time, so user_id is not validated here — but the Stripe
// customer id, display name, and billing email are all required so
// downstream Lago reconciliation has the fields it needs.
func validateShellAccountInput(req CreateShellAccountRequest) error {
	if req.StripeCustomerID == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "stripe_customer_id is required")
	}
	if req.DisplayName == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "display_name is required")
	}
	if req.BillingEmail == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "billing_email is required")
	}
	return nil
}

// WithPlans wires the plan repository so the ActivatePlan use case can
// resolve plan_code → plan_id and write account_plans. Nil is rejected
// so a mis-composed container fails loudly at startup rather than at
// the first plan-selection request.
func (s *AccountService) WithPlans(plans ports.PlanRepository) *AccountService {
	if plans == nil {
		panic("application: WithPlans called with nil plans repository")
	}
	s.plans = plans
	return s
}

// WithEntitlements wires the entitlement read port so
// ListEntitlementsForUser can resolve the per-(user × app) projection
// the auth-server claim enricher reads at token-issuance time. Nil is
// rejected so a mis-composed container fails at startup rather than at
// the first claim-enrichment request.
func (s *AccountService) WithEntitlements(entitlements ports.EntitlementRepository) *AccountService {
	if entitlements == nil {
		panic("application: WithEntitlements called with nil entitlements repository")
	}
	s.entitlements = entitlements
	return s
}

// WithLago wires the outbound Lago client EnsureBillingPortal depends
// on. Nil is accepted deliberately: deployments without LAGO_API_URL
// run with a nil client and the billing-portal use case returns
// ErrCodeFailedPrecondition so the HTTP handler can degrade to a 503
// instead of panicking. This matches UserPlansFetcher's unwired-is-ok
// convention elsewhere.
func (s *AccountService) WithLago(client ports.LagoClient) *AccountService {
	s.lago = client
	return s
}

// EnsureBillingPortalResult carries the hosted-portal URL back to the
// HTTP handler. The AccountID and LagoCustomerID fields exist for
// audit-trail observability — the HTTP response only emits PortalURL,
// but the use case returns the whole story so tests can pin exactly
// what the Lago-sync step attached.
type EnsureBillingPortalResult struct {
	AccountID       string
	LagoCustomerID  string
	PortalURL       string
	CustomerCreated bool // true the first time Lago minted a customer_id for this account
}

// EnsureBillingPortal performs the lazy Lago sync + returns the
// hosted-portal URL. Called from GET /users/{user_id}/billing-portal
// — the user clicks "Add payment method" on Aurora's /trial-expired,
// the request lands here, and this method guarantees a Lago customer
// + subscription exist before redirecting.
//
// Idempotent: a repeat call on an already-synced account hits
// UpsertCustomer (Lago-side idempotent on external_id), reuses the
// stored LagoCustomerID, and asks Lago for a fresh signed URL.
// Non-fatal fallbacks live at the container boundary — a nil
// LagoClient surfaces here as ErrCodeUnavailable so the handler can
// emit 503 without the service panicking.
func (s *AccountService) EnsureBillingPortal(ctx context.Context, userID string) (*EnsureBillingPortalResult, error) {
	if userID == "" {
		return nil, apperrors.New(apperrors.ErrCodeBadRequest, "user_id is required")
	}
	if s.lago == nil {
		return nil, apperrors.New(apperrors.ErrCodeUnavailable, "billing portal is not configured")
	}
	acc, err := s.repo.FindByUserID(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("resolving personal account for %q: %w", userID, err)
	}
	lagoID, created, err := s.ensureLagoCustomer(ctx, acc)
	if err != nil {
		return nil, err
	}
	if err := s.ensureLagoSubscription(ctx, acc); err != nil {
		return nil, err
	}
	portalURL, err := s.lago.GeneratePortalURL(ctx, acc.ID)
	if err != nil {
		return nil, fmt.Errorf("generating portal url: %w", err)
	}
	return &EnsureBillingPortalResult{
		AccountID:       acc.ID,
		LagoCustomerID:  lagoID,
		PortalURL:       portalURL,
		CustomerCreated: created,
	}, nil
}

// ensureLagoSubscription upserts a Lago subscription for the
// account's currently-active plan so the hosted portal has a sub
// to attach the card to. Without this, the user adds a payment
// method against a customer that has no subscription, nothing gets
// billed, and no subscription.started webhook ever fires.
//
// Idempotent: Lago upserts by external_id (= account_plans.id);
// repeat calls are no-ops. The lago_subscription_id column is
// stamped on first sync so the webhook handler can match inbound
// events — once stamped, we skip the Lago round-trip on subsequent
// portal visits.
//
// Nil active plan is a soft miss (nothing to sync) — logs nothing,
// returns nil. Happens when a signup landed but auto-provision
// skipped the account; EnsureBillingPortal then still returns a
// portal URL so the user can at least add a card.
func (s *AccountService) ensureLagoSubscription(ctx context.Context, acc *domain.Account) error {
	if s.plans == nil {
		return nil
	}
	active, err := s.plans.FindActivePlanForAccount(ctx, acc.ID)
	if err != nil {
		return fmt.Errorf("resolving active plan for lago sync: %w", err)
	}
	if active == nil || active.AccountPlan.LagoSubscriptionID != "" {
		return nil
	}
	return s.pushLagoSubscription(ctx, acc, active)
}

// pushLagoSubscription does the Lago round-trip + attach back to the
// local row. Split from ensureLagoSubscription so the short-circuit
// preconditions (no plans repo, no active plan, already synced) stay
// one function and the I/O-heavy path stays another — each inside
// the gocyclo budget.
func (s *AccountService) pushLagoSubscription(ctx context.Context, acc *domain.Account, active *ports.ActivePlanForSync) error {
	externalSubscriptionID := active.AccountPlan.ID
	trialEndedAt := time.Time{}
	if active.AccountPlan.TrialEndsAt != nil {
		trialEndedAt = *active.AccountPlan.TrialEndsAt
	}
	if _, err := s.lago.UpsertSubscription(ctx, ports.UpsertSubscriptionInput{
		ExternalCustomerID:     acc.ID,
		ExternalSubscriptionID: externalSubscriptionID,
		PlanCode:               active.PlanCode,
		SubscriptionAt:         active.AccountPlan.ValidFrom,
		TrialEndedAt:           trialEndedAt,
	}); err != nil {
		return fmt.Errorf("upserting lago subscription: %w", err)
	}
	if err := s.plans.AttachLagoSubscriptionID(ctx, active.AccountPlan.ID, externalSubscriptionID); err != nil {
		return fmt.Errorf("attaching lago subscription id: %w", err)
	}
	return nil
}

// ensureLagoCustomer upserts the Lago customer for acc and persists
// the returned Lago id if it was not already attached. Split from
// EnsureBillingPortal so the orchestrator stays within the gocyclo
// budget and the attach/skip branches read cleanly.
//
// Snapshots acc.LagoCustomerID BEFORE calling AttachLagoCustomer
// because the memory repository shares the backing pointer — by the
// time Attach returns, acc.LagoCustomerID already carries the new
// value, so evaluating "was it empty before?" post-attach would read
// as false on a genuine first-time create.
func (s *AccountService) ensureLagoCustomer(ctx context.Context, acc *domain.Account) (string, bool, error) {
	wasEmpty := acc.LagoCustomerID == ""
	lagoID, err := s.lago.UpsertCustomer(ctx, acc.ID, acc.DisplayName, acc.BillingEmail)
	if err != nil {
		return "", false, fmt.Errorf("upserting lago customer: %w", err)
	}
	if acc.LagoCustomerID == lagoID {
		return lagoID, false, nil
	}
	if err := s.repo.AttachLagoCustomer(ctx, acc.ID, lagoID); err != nil {
		return "", false, fmt.Errorf("attaching lago customer: %w", err)
	}
	return lagoID, wasEmpty, nil
}

// ListEntitlementsForUser returns the per-app entitlement projection
// for userID. Rows come from the entitlement repository with the raw
// catalog join (plan, trial window, bundles) populated; this method
// derives [domain.EntitlementStatus] from the row's TrialEndsAt +
// LagoSubscriptionID + the injected clock so the trial boundary is
// evaluated at exactly one point in the call graph.
//
// Empty slice (nil error) when the user has no app entitlements — a
// just-signed-up user with no seats, or a user whose only seat is on
// an account with no active plan. ErrCodeBadRequest on an empty
// userID. ErrCodeInternal if the repository was never wired.
func (s *AccountService) ListEntitlementsForUser(ctx context.Context, userID string) ([]domain.AppEntitlement, error) {
	if userID == "" {
		return nil, apperrors.New(apperrors.ErrCodeBadRequest, "user_id is required")
	}
	if s.entitlements == nil {
		return nil, apperrors.New(apperrors.ErrCodeInternal, "entitlement repository not configured")
	}
	rows, err := s.entitlements.ListAppEntitlementsByUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("listing entitlements for %q: %w", userID, err)
	}
	now := s.now()
	for i := range rows {
		rows[i].Status = domain.ComputeEntitlementStatus(
			rows[i].TrialEndsAt, rows[i].LagoSubscriptionID, rows[i].LagoStatus, now,
		)
	}
	return rows, nil
}

// ActivatePlanRequest is the shape the HTTP handler forwards to
// ActivatePlan. LagoSubscriptionID is empty on the free-plan path;
// paid plans carry the subscription identifier Lago handed back so
// downstream reconciliation can join account_plans × Lago.
type ActivatePlanRequest struct {
	AccountID          string
	PlanCode           string
	LagoSubscriptionID string
}

// ActivatePlanResult is the ActivatePlan return shape. Row is the
// (fresh or existing) account_plans row; Plan is the resolved catalog
// row so the caller can branch on tier (E5-S3 free/paid distinction)
// without a second lookup; Created flips false on an idempotent
// replay so the caller can distinguish 201 from 200 without a
// timestamp sniff.
type ActivatePlanResult struct {
	Row     *domain.AccountPlan
	Plan    *domain.Plan
	Created bool
}

// ActivatePlan is the E5-S2 use case: the login-ui plan picker has
// converged on a plan and Lago has recorded the customer/subscription
// pair; entitlements-service now writes the account_plans row so the
// switcher, seat-allowance, and MCP-gating reads all reflect the
// chosen plan.
//
// Idempotent on (account_id, plan_code): a replay returns the existing
// row with created=false and no duplicate audit event. A different-plan
// active row surfaces as ErrCodeConflict (409) — plan changes route
// through a distinct future endpoint.
//
// The plan_activated audit event fires only on the create path so a
// replayed provisioning call does not double-count. Emit failure
// surfaces to the caller — the login-ui composite backs off and retries,
// which is the correct behaviour when the audit sink is momentarily
// unavailable.
func (s *AccountService) ActivatePlan(ctx context.Context, req ActivatePlanRequest) (*ActivatePlanResult, error) {
	if s.plans == nil {
		return nil, apperrors.New(apperrors.ErrCodeInternal, "plan repository not configured")
	}
	if err := validateActivatePlanInput(req); err != nil {
		return nil, err
	}
	plan, err := s.plans.FindPlanByCode(ctx, req.PlanCode)
	if err != nil {
		return nil, fmt.Errorf("resolving plan code %q: %w", req.PlanCode, err)
	}
	validFrom := s.now()
	row, created, err := s.plans.ActivateAccountPlan(ctx, ports.ActivateAccountPlanInput{
		AccountID:          req.AccountID,
		PlanID:             plan.ID,
		LagoSubscriptionID: req.LagoSubscriptionID,
		ValidFrom:          validFrom,
		TrialEndsAt:        resolveTrialEndsAt(plan, validFrom),
	})
	if err != nil {
		return nil, fmt.Errorf("activating account plan: %w", err)
	}
	if created {
		if err := s.emitPlanActivated(ctx, row, plan); err != nil {
			return nil, err
		}
	}
	return &ActivatePlanResult{Row: row, Plan: plan, Created: created}, nil
}

// validateActivatePlanInput enforces wire-boundary shape rules.
// Extracted so ActivatePlan stays under the gocyclo budget.
func validateActivatePlanInput(req ActivatePlanRequest) error {
	if req.AccountID == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "account_id is required")
	}
	if req.PlanCode == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "plan_code is required")
	}
	return nil
}

// emitPlanActivated emits the ADR-0018 plan_activated event. Actor is
// the account (subject_id) since the acting principal at this hop is
// the login-ui service; the account is the thing being modified. Attrs
// carry plan_code + tier so a post-hoc reader can price the tier
// distribution without joining plans.
func (s *AccountService) emitPlanActivated(ctx context.Context, row *domain.AccountPlan, plan *domain.Plan) error {
	if err := s.emitter.Emit(ctx, audit.Event{
		EventType:      "plan_activated",
		Service:        s.service,
		ActorType:      audit.ActorTypeService,
		ActorID:        s.service,
		SubjectID:      row.AccountID,
		Resource:       "endpoint:accounts.plans",
		ResourceKind:   audit.ResourceKindEndpoint,
		ResourceID:     "accounts.plans",
		ResourceParent: s.service,
		ResourcePath:   s.service + "/endpoint/accounts.plans",
		Action:         "activate_plan",
		Decision:       audit.DecisionAllow,
		Attrs: map[string]any{
			"account_id":           row.AccountID,
			"plan_id":              row.PlanID,
			"plan_code":            plan.Code,
			"plan_tier":            plan.Tier,
			"lago_subscription_id": row.LagoSubscriptionID,
		},
	}); err != nil {
		return fmt.Errorf("audit emit (plan_activated): %w", err)
	}
	return nil
}

// emitAccountCreated emits the ADR-0018 account_created event. Follows
// the E4 audit-fixtures pattern — every resource-taxonomy field
// populated so downstream metering can route on route-level provenance.
func (s *AccountService) emitAccountCreated(ctx context.Context, acc *domain.Account) error {
	if err := s.emitter.Emit(ctx, audit.Event{
		EventType:      "account_created",
		Service:        s.service,
		ActorType:      audit.ActorTypeUser,
		ActorID:        acc.UserID,
		SubjectID:      acc.ID,
		Resource:       "endpoint:accounts.personal",
		ResourceKind:   audit.ResourceKindEndpoint,
		ResourceID:     "accounts.personal",
		ResourceParent: s.service,
		ResourcePath:   s.service + "/endpoint/accounts.personal",
		Action:         "create",
		Decision:       audit.DecisionAllow,
		Attrs: map[string]any{
			"billing_email": acc.BillingEmail,
			"personal":      true,
		},
	}); err != nil {
		return fmt.Errorf("audit emit (account_created): %w", err)
	}
	return nil
}

// emitShellAccountCreated emits the ADR-0018 account_shell_created
// event. Fires only on the insert path (not on idempotent replay).
// resolveTrialEndsAt turns the plan's trial window into an absolute
// timestamp pinned at ValidFrom. Returns nil when the plan has no
// trial (plan.TrialDays == 0). Kept small and side-effect-free so
// ActivatePlan stays inside the gocyclo budget.
func resolveTrialEndsAt(plan *domain.Plan, validFrom time.Time) *time.Time {
	if plan == nil || plan.TrialDays <= 0 {
		return nil
	}
	t := validFrom.Add(time.Duration(plan.TrialDays) * 24 * time.Hour)
	return &t
}

// ActorType is "service" (not "user") because the portal admin
// surface is machine-to-machine — no end-user has yet claimed the
// shell. Attrs carry the Stripe customer id so downstream reconcilers
// can join the new entitlements account against Lago without a
// second lookup.
func (s *AccountService) emitShellAccountCreated(ctx context.Context, acc *domain.Account) error {
	if err := s.emitter.Emit(ctx, audit.Event{
		EventType:      "account_shell_created",
		Service:        s.service,
		ActorType:      audit.ActorTypeService,
		ActorID:        s.service,
		SubjectID:      acc.ID,
		Resource:       "endpoint:admin.accounts",
		ResourceKind:   audit.ResourceKindEndpoint,
		ResourceID:     "admin.accounts",
		ResourceParent: s.service,
		ResourcePath:   s.service + "/endpoint/admin.accounts",
		Action:         "create",
		Decision:       audit.DecisionAllow,
		Attrs: map[string]any{
			"billing_email":      acc.BillingEmail,
			"stripe_customer_id": acc.StripeCustomerID,
			"personal":           false,
			"shell":              true,
		},
	}); err != nil {
		return fmt.Errorf("audit emit (account_shell_created): %w", err)
	}
	return nil
}

// AutoProvisionResult reports which plans AutoProvisionDefaultPlans
// activated. Activated carries the plan codes that newly became
// active on this call; Skipped carries codes that were already
// active (idempotent replays) so the caller can distinguish
// "first-time provision" from "second signup hook fire" without
// re-reading account_plans.
type AutoProvisionResult struct {
	AccountID string
	Activated []string
	Skipped   []string
}

// AutoProvisionDefaultPlans attaches every catalog plan with
// auto_provision_on_signup = TRUE to userID's personal account.
// Idempotent: a repeat call returns the previously-activated plans
// in Skipped and (if the catalog changed) any newly-flagged plans in
// Activated.
//
// Fails loudly on a missing personal account (ErrCodeNotFound) or an
// unwired plan repository (ErrCodeInternal). A per-plan ActivatePlan
// failure stops the loop and returns what was activated so far —
// partial progress is preserved and a retry picks up where the
// previous call failed.
func (s *AccountService) AutoProvisionDefaultPlans(ctx context.Context, userID string) (*AutoProvisionResult, error) {
	if userID == "" {
		return nil, apperrors.New(apperrors.ErrCodeBadRequest, "user_id is required")
	}
	if s.plans == nil {
		return nil, apperrors.New(apperrors.ErrCodeInternal, "plan repository not configured")
	}
	acc, err := s.repo.FindByUserID(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("resolving personal account for %q: %w", userID, err)
	}
	flagged, err := s.plans.ListAutoProvisionPlans(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing auto-provision plans: %w", err)
	}
	res := &AutoProvisionResult{AccountID: acc.ID}
	for _, p := range flagged {
		if err := s.activateOne(ctx, acc.ID, p.Code, res); err != nil {
			return res, err
		}
	}
	return res, nil
}

// activateOne runs the inner body of the AutoProvisionDefaultPlans
// loop. Extracted so the parent function stays inside the gocyclo
// budget — the activation branch plus the Created/Skipped bucketing
// alone pushes the loop body over.
func (s *AccountService) activateOne(ctx context.Context, accountID, planCode string, res *AutoProvisionResult) error {
	activation, err := s.ActivatePlan(ctx, ActivatePlanRequest{
		AccountID: accountID,
		PlanCode:  planCode,
	})
	if err != nil {
		return fmt.Errorf("auto-provisioning %q: %w", planCode, err)
	}
	if activation.Created {
		res.Activated = append(res.Activated, planCode)
	} else {
		res.Skipped = append(res.Skipped, planCode)
	}
	return nil
}
