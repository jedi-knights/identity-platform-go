package memory

import (
	"context"
	"sort"
	"time"

	"github.com/jedi-knights/go-platform/apperrors"

	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/domain"
	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/ports"
)

// cloneTimePtr returns a copy of the pointed-to time, or nil for nil.
// Prevents the caller from mutating the stored row's TrialEndsAt by
// swapping the pointer out from under us.
func cloneTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	out := *t
	return &out
}

// Compile-time assertion that AccountRepository satisfies PlanRepository.
// Declared here so the plan-catalog surface stays discoverable next to
// its methods; the account/seat asserts stay in account_repo.go.
var _ ports.PlanRepository = (*AccountRepository)(nil)

// AddPlan seeds a plan into the catalog for tests. Real production seed
// happens via SQL fixtures in the postgres adapter's migrations; the
// memory adapter has no catalog by default. Not part of any port.
func (r *AccountRepository) AddPlan(p domain.Plan) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.plans == nil {
		r.plans = make(map[string]*domain.Plan)
	}
	plan := p
	r.plans[p.Code] = &plan
}

// FindPlanByCode returns the catalog row for code, or ErrCodeNotFound
// when no such plan exists. Codes are the Lago plan.code strings the
// login-ui plan picker submits — the two catalogs stay in lockstep.
func (r *AccountRepository) FindPlanByCode(_ context.Context, code string) (*domain.Plan, error) {
	if code == "" {
		return nil, apperrors.New(apperrors.ErrCodeBadRequest, "plan code is required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.plans[code]
	if !ok {
		return nil, apperrors.New(apperrors.ErrCodeNotFound, "plan not found: "+code)
	}
	out := *p
	return &out, nil
}

// ActivateAccountPlan attaches a plan to an account. Idempotent on
// (account_id, plan_id) — repeat calls return the existing active row
// with created=false. A different-plan active row surfaces as
// ErrCodeConflict; the application layer maps that to a 409 so the
// caller distinguishes "already provisioned" from a plan-change
// attempt (out of scope for E5-S2).
//
// The memory implementation also mirrors the activation into activePlan
// so ListByUserID reports the joined plan without any test-side setup.
// This matches the postgres LEFT JOIN semantics — activation is
// immediately visible on the switcher read.
func (r *AccountRepository) ActivateAccountPlan(_ context.Context, in ports.ActivateAccountPlanInput) (*domain.AccountPlan, bool, error) {
	if err := validateActivateInput(in); err != nil {
		return nil, false, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if existing, ok := r.accountPlans[in.AccountID]; ok {
		if existing.PlanID != in.PlanID {
			return nil, false, apperrors.New(apperrors.ErrCodeConflict,
				"account already has an active plan; plan change is not supported here")
		}
		out := *existing
		return &out, false, nil
	}
	id, err := newID()
	if err != nil {
		return nil, false, err
	}
	row := &domain.AccountPlan{
		ID:                 id,
		AccountID:          in.AccountID,
		PlanID:             in.PlanID,
		ValidFrom:          in.ValidFrom,
		LagoSubscriptionID: in.LagoSubscriptionID,
		TrialEndsAt:        cloneTimePtr(in.TrialEndsAt),
		CreatedAt:          in.ValidFrom,
		UpdatedAt:          in.ValidFrom,
	}
	if r.accountPlans == nil {
		r.accountPlans = make(map[string]*domain.AccountPlan)
	}
	r.accountPlans[in.AccountID] = row
	r.mirrorActivePlanLocked(in.AccountID, in.PlanID)
	out := *row
	return &out, true, nil
}

// mirrorActivePlanLocked keeps the memory adapter's ListByUserID join
// projection in sync with the account_plans state. Called under the
// mutex — do not acquire it again here. Silently noops when the plan
// is unknown, matching the postgres behaviour where a missing catalog
// row would have failed the FK before this method could run.
func (r *AccountRepository) mirrorActivePlanLocked(accountID, planID string) {
	if r.activePlan == nil {
		r.activePlan = make(map[string]domain.PlanSummary)
	}
	for _, p := range r.plans {
		if p.ID == planID {
			r.activePlan[accountID] = domain.PlanSummary{
				ID:          p.ID,
				Code:        p.Code,
				DisplayName: p.DisplayName,
			}
			return
		}
	}
}

// ListAutoProvisionPlans returns every seeded plan with the
// auto_provision_on_signup flag set. Mirrors the postgres adapter's
// stable-order contract (sorted by Code ascending) so tests can
// compare slices positionally.
func (r *AccountRepository) ListAutoProvisionPlans(_ context.Context) ([]domain.Plan, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []domain.Plan
	for _, p := range r.plans {
		if p.AutoProvisionOnSignup {
			out = append(out, *p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Code < out[j].Code })
	return out, nil
}

// UpdateLagoStatusBySubscriptionID walks the stored account_plans for
// an active row (valid_until nil) whose lago_subscription_id matches
// and overwrites its lago_status. Returns the matched row's account_id
// for audit, or empty string when no match — the webhook handler
// converts empty into a 200 OK rather than a Lago-retry loop.
func (r *AccountRepository) UpdateLagoStatusBySubscriptionID(_ context.Context, lagoSubscriptionID, lagoStatus string) (string, error) {
	if lagoSubscriptionID == "" {
		return "", apperrors.New(apperrors.ErrCodeBadRequest, "lago_subscription_id is required")
	}
	if lagoStatus == "" {
		return "", apperrors.New(apperrors.ErrCodeBadRequest, "lago_status is required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, row := range r.accountPlans {
		if row.LagoSubscriptionID == lagoSubscriptionID && row.ValidUntil == nil {
			row.LagoStatus = lagoStatus
			return row.AccountID, nil
		}
	}
	return "", nil
}

// FindActivePlanForAccount returns the account's active plan row
// joined against the seeded plan catalog so callers (EnsureBilling
// Portal) see plan.code without a second lookup. Returns nil (nil
// error) when no active plan exists for the account.
func (r *AccountRepository) FindActivePlanForAccount(_ context.Context, accountID string) (*ports.ActivePlanForSync, error) {
	if accountID == "" {
		return nil, apperrors.New(apperrors.ErrCodeBadRequest, "account_id is required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	row, ok := r.accountPlans[accountID]
	if !ok || row.ValidUntil != nil {
		return nil, nil
	}
	planCode := ""
	for _, p := range r.plans {
		if p.ID == row.PlanID {
			planCode = p.Code
			break
		}
	}
	ap := *row
	ap.TrialEndsAt = cloneTimePtr(row.TrialEndsAt)
	return &ports.ActivePlanForSync{AccountPlan: ap, PlanCode: planCode}, nil
}

// AttachLagoSubscriptionID stamps externalSubscriptionID onto the
// account_plan row's lago_subscription_id. Returns ErrCodeNotFound
// when no row matches accountPlanID — the postgres adapter returns
// the same shape so the application layer can rely on one semantic.
func (r *AccountRepository) AttachLagoSubscriptionID(_ context.Context, accountPlanID, externalSubscriptionID string) error {
	if accountPlanID == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "account_plan_id is required")
	}
	if externalSubscriptionID == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "external_subscription_id is required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, row := range r.accountPlans {
		if row.ID == accountPlanID {
			row.LagoSubscriptionID = externalSubscriptionID
			return nil
		}
	}
	return apperrors.New(apperrors.ErrCodeNotFound, "account plan not found: "+accountPlanID)
}

// DebugAccountPlanLagoStatus returns the stored lago_status for an
// account's active plan. Test-only — the port surface is kept
// minimal. Returns empty string when no active plan exists.
func (r *AccountRepository) DebugAccountPlanLagoStatus(accountID string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if row, ok := r.accountPlans[accountID]; ok {
		return row.LagoStatus
	}
	return ""
}

// DebugAccountPlanLagoSubscriptionID returns the stored lago
// subscription external id for an account's active plan. Test-only.
// Returns empty string when no active plan exists.
func (r *AccountRepository) DebugAccountPlanLagoSubscriptionID(accountID string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if row, ok := r.accountPlans[accountID]; ok {
		return row.LagoSubscriptionID
	}
	return ""
}

// validateActivateInput enforces wire-boundary shape rules so
// ActivateAccountPlan never inserts a row with an empty FK.
func validateActivateInput(in ports.ActivateAccountPlanInput) error {
	if in.AccountID == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "account_id is required")
	}
	if in.PlanID == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "plan_id is required")
	}
	if in.ValidFrom.IsZero() {
		return apperrors.New(apperrors.ErrCodeBadRequest, "valid_from is required")
	}
	return nil
}
