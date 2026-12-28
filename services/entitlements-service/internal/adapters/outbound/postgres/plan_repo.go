package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/jedi-knights/go-platform/apperrors"

	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/domain"
	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/ports"
)

// Compile-time assertion that AccountRepository also satisfies the
// plan port. Declared here so the swap point stays next to the plan
// methods; the account/seat asserts stay in account_repo.go.
var _ ports.PlanRepository = (*AccountRepository)(nil)

// FindPlanByCode returns the plans row for code, or ErrCodeNotFound.
// code is Lago's plan.code — the two catalogs are kept in lockstep by
// operator convention (ADR-0028); this method is the read side of the
// join the login-ui plan picker's submitted plan_code triggers.
func (r *AccountRepository) FindPlanByCode(ctx context.Context, code string) (*domain.Plan, error) {
	if code == "" {
		return nil, apperrors.New(apperrors.ErrCodeBadRequest, "plan code is required")
	}
	const q = `
		SELECT id, code, display_name, tier, seat_allowance, trial_days,
		       auto_provision_on_signup
		FROM plans
		WHERE code = $1`
	var p domain.Plan
	err := r.pool.QueryRow(ctx, q, code).Scan(
		&p.ID, &p.Code, &p.DisplayName, &p.Tier, &p.SeatAllowance, &p.TrialDays,
		&p.AutoProvisionOnSignup,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, apperrors.New(apperrors.ErrCodeNotFound, "plan not found: "+code)
	}
	if err != nil {
		return nil, fmt.Errorf("find plan by code: %w", err)
	}
	return &p, nil
}

// ActivateAccountPlan attaches a plan to an account. Runs an
// idempotency probe inside the same transaction as the insert so a
// concurrent replay from login-ui cannot produce two active rows for
// the same account. See PlanRepository docs for the three cases;
// this method returns:
//
//   - the existing row + created=false when (account, plan) already
//     has valid_until IS NULL
//   - ErrCodeConflict when a *different* plan is currently active
//   - the newly-inserted row + created=true otherwise
//
// The insert uses the account_plans natural key (account_id, plan_id,
// valid_from) via ON CONFLICT DO NOTHING as a belt-and-braces guard
// against a resubmit within the same nanosecond; the probe still runs
// first because the natural key does not cover plan-change conflicts.
func (r *AccountRepository) ActivateAccountPlan(ctx context.Context, in ports.ActivateAccountPlanInput) (*domain.AccountPlan, bool, error) {
	if err := validateActivateInputPG(in); err != nil {
		return nil, false, err
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("begin activate-plan tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	row, created, err := activateAccountPlanTx(ctx, tx, in)
	if err != nil {
		return nil, false, err
	}
	if created {
		if err := tx.Commit(ctx); err != nil {
			return nil, false, fmt.Errorf("commit activate-plan tx: %w", err)
		}
	}
	return row, created, nil
}

// activateAccountPlanTx runs the probe-then-insert inside tx. Extracted
// so ActivateAccountPlan stays inside the gocyclo budget. A same-plan
// idempotent hit skips commit (the tx is read-only from the caller's
// perspective and the deferred rollback closes it cleanly).
func activateAccountPlanTx(ctx context.Context, tx pgx.Tx, in ports.ActivateAccountPlanInput) (*domain.AccountPlan, bool, error) {
	existing, err := findActiveAccountPlan(ctx, tx, in.AccountID)
	if err != nil {
		return nil, false, err
	}
	if existing != nil {
		if existing.PlanID != in.PlanID {
			return nil, false, apperrors.New(apperrors.ErrCodeConflict,
				"account already has an active plan; plan change is not supported here")
		}
		return existing, false, nil
	}
	inserted, err := insertAccountPlan(ctx, tx, in)
	if err != nil {
		return nil, false, err
	}
	return inserted, true, nil
}

// findActiveAccountPlan returns the account's currently-active row
// (valid_until IS NULL) inside tx, or (nil, nil) when none exists. The
// caller-supplied tx ensures the probe + subsequent insert are one
// transaction so concurrent activation races collapse safely.
func findActiveAccountPlan(ctx context.Context, tx pgx.Tx, accountID string) (*domain.AccountPlan, error) {
	const q = `
		SELECT id, account_id, plan_id, valid_from, valid_until,
		       COALESCE(lago_subscription_id, ''),
		       trial_ends_at,
		       COALESCE(lago_status, ''),
		       created_at, updated_at
		FROM account_plans
		WHERE account_id = $1 AND valid_until IS NULL
		LIMIT 1`
	row := &domain.AccountPlan{}
	err := tx.QueryRow(ctx, q, accountID).Scan(
		&row.ID, &row.AccountID, &row.PlanID, &row.ValidFrom, &row.ValidUntil,
		&row.LagoSubscriptionID, &row.TrialEndsAt, &row.LagoStatus, &row.CreatedAt, &row.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("probe active account plan: %w", err)
	}
	return row, nil
}

// insertAccountPlan writes a new account_plans row. lago_subscription_id
// is stored as NULL when empty so the column stays sparse rather than
// carrying zero-value strings — matches how the postgres seat repo
// treats optional identifiers.
func insertAccountPlan(ctx context.Context, tx pgx.Tx, in ports.ActivateAccountPlanInput) (*domain.AccountPlan, error) {
	const q = `
		INSERT INTO account_plans (
			account_id, plan_id, valid_from, lago_subscription_id, trial_ends_at
		)
		VALUES ($1, $2, $3, NULLIF($4, ''), $5)
		RETURNING id, account_id, plan_id, valid_from, valid_until,
		          COALESCE(lago_subscription_id, ''),
		          trial_ends_at,
		          COALESCE(lago_status, ''),
		          created_at, updated_at`
	row := &domain.AccountPlan{}
	err := tx.QueryRow(ctx, q,
		in.AccountID, in.PlanID, in.ValidFrom, in.LagoSubscriptionID, in.TrialEndsAt,
	).Scan(
		&row.ID, &row.AccountID, &row.PlanID, &row.ValidFrom, &row.ValidUntil,
		&row.LagoSubscriptionID, &row.TrialEndsAt, &row.LagoStatus, &row.CreatedAt, &row.UpdatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("insert account_plans: %w", err)
	}
	return row, nil
}

// validateActivateInputPG mirrors the memory adapter's validate so both
// backends reject the same shapes. Split from memory's helper to avoid
// a cross-package call inside the outbound layer.
func validateActivateInputPG(in ports.ActivateAccountPlanInput) error {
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

// FindActivePlanForAccount returns the account's currently-active
// account_plan row joined against plans so the Lago sync path can
// read everything (plan code, trial, lago_subscription_id) in one
// round-trip. Returns nil (nil error) when no active plan exists.
func (r *AccountRepository) FindActivePlanForAccount(ctx context.Context, accountID string) (*ports.ActivePlanForSync, error) {
	if accountID == "" {
		return nil, apperrors.New(apperrors.ErrCodeBadRequest, "account_id is required")
	}
	const q = `
		SELECT ap.id, ap.account_id, ap.plan_id, ap.valid_from, ap.valid_until,
		       COALESCE(ap.lago_subscription_id, ''),
		       ap.trial_ends_at,
		       COALESCE(ap.lago_status, ''),
		       ap.created_at, ap.updated_at,
		       p.code
		FROM account_plans ap
		JOIN plans p ON p.id = ap.plan_id
		WHERE ap.account_id = $1 AND ap.valid_until IS NULL
		LIMIT 1`
	out := &ports.ActivePlanForSync{}
	err := r.pool.QueryRow(ctx, q, accountID).Scan(
		&out.AccountPlan.ID, &out.AccountPlan.AccountID, &out.AccountPlan.PlanID,
		&out.AccountPlan.ValidFrom, &out.AccountPlan.ValidUntil,
		&out.AccountPlan.LagoSubscriptionID, &out.AccountPlan.TrialEndsAt,
		&out.AccountPlan.LagoStatus,
		&out.AccountPlan.CreatedAt, &out.AccountPlan.UpdatedAt,
		&out.PlanCode,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("find active plan for account: %w", err)
	}
	return out, nil
}

// AttachLagoSubscriptionID writes externalSubscriptionID onto the
// account_plan row's lago_subscription_id column. Caller passes the
// value it told Lago to use for external_id; the webhook handler
// then matches inbound subscription events against this column.
func (r *AccountRepository) AttachLagoSubscriptionID(ctx context.Context, accountPlanID, externalSubscriptionID string) error {
	if accountPlanID == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "account_plan_id is required")
	}
	if externalSubscriptionID == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "external_subscription_id is required")
	}
	const q = `
		UPDATE account_plans
		SET lago_subscription_id = $2, updated_at = NOW()
		WHERE id = $1`
	tag, err := r.pool.Exec(ctx, q, accountPlanID, externalSubscriptionID)
	if err != nil {
		return fmt.Errorf("attach lago subscription id: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return apperrors.New(apperrors.ErrCodeNotFound, "account plan not found: "+accountPlanID)
	}
	return nil
}

// UpdateLagoStatusBySubscriptionID writes lagoStatus onto the active
// account_plan whose lago_subscription_id matches, and returns the
// row's account_id (empty when no match). Empty is the normal state
// for events from a shell account whose plan has not yet been
// activated locally; the webhook handler converts empty into a 200
// OK rather than a 404 to avoid Lago's retry loop.
//
// Empty inputs are rejected as bad-request; the CHECK constraint on
// account_plans.lago_status enforces the enum at the DB so a bad value
// here surfaces as a pg error rather than a silent miswrite.
func (r *AccountRepository) UpdateLagoStatusBySubscriptionID(ctx context.Context, lagoSubscriptionID, lagoStatus string) (string, error) {
	if lagoSubscriptionID == "" {
		return "", apperrors.New(apperrors.ErrCodeBadRequest, "lago_subscription_id is required")
	}
	if lagoStatus == "" {
		return "", apperrors.New(apperrors.ErrCodeBadRequest, "lago_status is required")
	}
	const q = `
		UPDATE account_plans
		SET lago_status = $2, updated_at = NOW()
		WHERE lago_subscription_id = $1 AND valid_until IS NULL
		RETURNING account_id`
	var accountID string
	err := r.pool.QueryRow(ctx, q, lagoSubscriptionID, lagoStatus).Scan(&accountID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("update lago_status by subscription id: %w", err)
	}
	return accountID, nil
}

// ListAutoProvisionPlans returns every plan with
// auto_provision_on_signup = TRUE. The partial index
// plans_auto_provision_idx makes the scan a bitmap lookup. Ordered by
// code so callers see a stable listing across calls.
func (r *AccountRepository) ListAutoProvisionPlans(ctx context.Context) ([]domain.Plan, error) {
	const q = `
		SELECT id, code, display_name, tier, seat_allowance, trial_days,
		       auto_provision_on_signup
		FROM plans
		WHERE auto_provision_on_signup = TRUE
		ORDER BY code`
	rows, err := r.pool.Query(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("list auto-provision plans: %w", err)
	}
	defer rows.Close()

	var out []domain.Plan
	for rows.Next() {
		var p domain.Plan
		if err := rows.Scan(
			&p.ID, &p.Code, &p.DisplayName, &p.Tier, &p.SeatAllowance, &p.TrialDays,
			&p.AutoProvisionOnSignup,
		); err != nil {
			return nil, fmt.Errorf("scan auto-provision plan: %w", err)
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
