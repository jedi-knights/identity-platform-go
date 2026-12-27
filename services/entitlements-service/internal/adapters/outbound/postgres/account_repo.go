// Package postgres provides a PostgreSQL-backed implementation of the
// entitlements-service outbound ports. Uses pgx/v5 for database access
// and golang-migrate for schema migrations. Migration files are
// embedded at compile time so the binary is self-contained.
package postgres

import (
	"context"
	"embed"
	"errors"
	"fmt"

	"github.com/golang-migrate/migrate/v4"
	pgxmigrate "github.com/golang-migrate/migrate/v4/database/pgx/v5"
	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/jedi-knights/go-platform/apperrors"

	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/domain"
	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/ports"
)

//go:embed migrations
var migrationsFS embed.FS

// Compile-time interface checks — mark the swap points from the memory
// adapter and catch drift at declaration site.
var (
	_ ports.AccountRepository = (*AccountRepository)(nil)
	_ ports.SeatRepository    = (*AccountRepository)(nil)
)

// AccountRepository is the Postgres-backed AccountRepository +
// SeatRepository. Safe for concurrent use — pgxpool manages its own
// connection pool.
type AccountRepository struct {
	pool *pgxpool.Pool
}

// NewAccountRepository constructs an AccountRepository backed by pool.
// pool must already be open and healthy — call Connect to obtain one.
func NewAccountRepository(pool *pgxpool.Pool) *AccountRepository {
	return &AccountRepository{pool: pool}
}

// Connect opens a pooled Postgres connection and verifies reachability
// with a ping. Caller owns the returned pool and must Close it on
// shutdown.
func Connect(ctx context.Context, databaseURL string) (*pgxpool.Pool, error) {
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return nil, fmt.Errorf("opening postgres pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("pinging postgres: %w", err)
	}
	return pool, nil
}

// RunMigrations applies all pending schema migrations embedded in the
// binary. Idempotent — safe to call at every startup.
func RunMigrations(databaseURL string) error {
	d, err := iofs.New(migrationsFS, "migrations")
	if err != nil {
		return fmt.Errorf("creating migration source: %w", err)
	}
	cfg, err := pgx.ParseConfig(databaseURL)
	if err != nil {
		return fmt.Errorf("parsing database URL: %w", err)
	}
	db := stdlib.OpenDB(*cfg)
	defer func() { _ = db.Close() }()
	driver, err := pgxmigrate.WithInstance(db, &pgxmigrate.Config{})
	if err != nil {
		return fmt.Errorf("creating migrate driver: %w", err)
	}
	m, err := migrate.NewWithInstance("iofs", d, "pgx5", driver)
	if err != nil {
		return fmt.Errorf("creating migrator: %w", err)
	}
	if err := m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return fmt.Errorf("running migrations: %w", err)
	}
	return nil
}

// UpsertPersonalAccount creates a personal account for userID or returns
// the existing one. Uses ON CONFLICT (user_id) on the accounts_user_id_
// unique_idx partial index to make the create idempotent under
// concurrent stampede. Wraps account + owner-seat in a single
// transaction so the two rows land together or not at all.
func (r *AccountRepository) UpsertPersonalAccount(ctx context.Context, userID, email string) (*domain.Account, error) {
	if err := validateUpsertInput(userID, email); err != nil {
		return nil, err
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	acc, created, err := upsertAccountRow(ctx, tx, userID, email)
	if err != nil {
		return nil, err
	}
	if created {
		if err := insertOwnerSeat(ctx, tx, acc.ID, userID); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit tx: %w", err)
	}
	return acc, nil
}

// validateUpsertInput enforces the wire-boundary shape rules so
// UpsertPersonalAccount stays under the gocyclo budget.
func validateUpsertInput(userID, email string) error {
	if userID == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "user_id is required")
	}
	if email == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "email is required")
	}
	return nil
}

// upsertAccountRow performs the account upsert. Returns created=true
// only when this call inserted the row; on the conflict path it looks
// up and returns the existing row without a second round-trip beyond
// the ON CONFLICT DO NOTHING probe.
func upsertAccountRow(ctx context.Context, tx pgx.Tx, userID, email string) (*domain.Account, bool, error) {
	const insert = `
		INSERT INTO accounts (display_name, billing_email, user_id)
		VALUES ($1, $2, $3)
		ON CONFLICT (user_id) WHERE user_id IS NOT NULL DO NOTHING
		RETURNING id, display_name, billing_email, COALESCE(user_id, ''),
		          COALESCE(lago_customer_id, ''), COALESCE(stripe_customer_id, ''),
		          created_at, updated_at`
	acc := &domain.Account{}
	err := tx.QueryRow(ctx, insert, email, email, userID).Scan(
		&acc.ID, &acc.DisplayName, &acc.BillingEmail, &acc.UserID,
		&acc.LagoCustomerID, &acc.StripeCustomerID, &acc.CreatedAt, &acc.UpdatedAt,
	)
	if err == nil {
		return acc, true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, false, fmt.Errorf("insert account: %w", err)
	}
	// Conflict path — read the existing row.
	const sel = `
		SELECT id, display_name, billing_email, COALESCE(user_id, ''),
		       COALESCE(lago_customer_id, ''), COALESCE(stripe_customer_id, ''),
		       created_at, updated_at
		FROM accounts WHERE user_id = $1`
	err = tx.QueryRow(ctx, sel, userID).Scan(
		&acc.ID, &acc.DisplayName, &acc.BillingEmail, &acc.UserID,
		&acc.LagoCustomerID, &acc.StripeCustomerID, &acc.CreatedAt, &acc.UpdatedAt,
	)
	if err != nil {
		return nil, false, fmt.Errorf("read existing account after conflict: %w", err)
	}
	return acc, false, nil
}

// insertOwnerSeat inserts the owner Seat row for a freshly-created
// account. Fires only on the create path; the ON CONFLICT clause is a
// belt-and-braces guard against the theoretical race where two
// transactions both see the account as new (should not happen given
// the upsert above, but the schema enforces it either way).
func insertOwnerSeat(ctx context.Context, tx pgx.Tx, accountID, userID string) error {
	const q = `
		INSERT INTO account_seats (account_id, user_id, role)
		VALUES ($1, $2, 'owner')
		ON CONFLICT (account_id, user_id) DO NOTHING`
	if _, err := tx.Exec(ctx, q, accountID, userID); err != nil {
		// pgconn.PgError is imported to make future error-code inspection
		// (e.g. distinguishing constraint violations) idiomatic.
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) {
			return fmt.Errorf("insert owner seat (%s): %w", pgErr.Code, err)
		}
		return fmt.Errorf("insert owner seat: %w", err)
	}
	return nil
}

// FindByUserID returns the personal account owned by userID or a
// not-found error when none exists.
func (r *AccountRepository) FindByUserID(ctx context.Context, userID string) (*domain.Account, error) {
	const q = `
		SELECT id, display_name, billing_email, COALESCE(user_id, ''),
		       COALESCE(lago_customer_id, ''), COALESCE(stripe_customer_id, ''),
		       created_at, updated_at
		FROM accounts WHERE user_id = $1`
	acc := &domain.Account{}
	err := r.pool.QueryRow(ctx, q, userID).Scan(
		&acc.ID, &acc.DisplayName, &acc.BillingEmail, &acc.UserID,
		&acc.LagoCustomerID, &acc.StripeCustomerID, &acc.CreatedAt, &acc.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, apperrors.New(apperrors.ErrCodeNotFound, "personal account not found for user "+userID)
	}
	if err != nil {
		return nil, fmt.Errorf("find account by user_id: %w", err)
	}
	return acc, nil
}

// UpsertShellAccountByStripeCustomer creates a billing-only shell
// account for stripeCustomerID or returns the existing shell when one
// already exists. Unlike UpsertPersonalAccount this path writes no
// owner seat — the shell is claimable later when the owning user
// authenticates via login-ui and a seat row is inserted against the
// pre-existing account.
//
// Uses ON CONFLICT (stripe_customer_id) WHERE stripe_customer_id IS
// NOT NULL on the partial-unique index created by migration 000005.
// Concurrent calls with the same stripeCustomerID are serialised by
// Postgres so the second caller sees the first's insert.
func (r *AccountRepository) UpsertShellAccountByStripeCustomer(ctx context.Context, stripeCustomerID, displayName, billingEmail string) (*domain.Account, bool, error) {
	if err := validateShellInput(stripeCustomerID, displayName, billingEmail); err != nil {
		return nil, false, err
	}
	const insert = `
		INSERT INTO accounts (display_name, billing_email, stripe_customer_id)
		VALUES ($1, $2, $3)
		ON CONFLICT (stripe_customer_id) WHERE stripe_customer_id IS NOT NULL DO NOTHING
		RETURNING id, display_name, billing_email, COALESCE(user_id, ''),
		          COALESCE(lago_customer_id, ''), COALESCE(stripe_customer_id, ''),
		          created_at, updated_at`
	acc := &domain.Account{}
	err := r.pool.QueryRow(ctx, insert, displayName, billingEmail, stripeCustomerID).Scan(
		&acc.ID, &acc.DisplayName, &acc.BillingEmail, &acc.UserID,
		&acc.LagoCustomerID, &acc.StripeCustomerID, &acc.CreatedAt, &acc.UpdatedAt,
	)
	if err == nil {
		return acc, true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, false, fmt.Errorf("insert shell account: %w", err)
	}
	// Conflict path — read the existing row keyed on stripe_customer_id.
	existing, err := r.FindByStripeCustomerID(ctx, stripeCustomerID)
	if err != nil {
		return nil, false, fmt.Errorf("read existing shell after conflict: %w", err)
	}
	return existing, false, nil
}

// FindByStripeCustomerID returns the account attached to
// stripeCustomerID, or ErrCodeNotFound when none exists. The
// partial-unique index on (stripe_customer_id) WHERE stripe_customer_id
// IS NOT NULL guarantees at most one match.
func (r *AccountRepository) FindByStripeCustomerID(ctx context.Context, stripeCustomerID string) (*domain.Account, error) {
	if stripeCustomerID == "" {
		return nil, apperrors.New(apperrors.ErrCodeBadRequest, "stripe_customer_id is required")
	}
	const q = `
		SELECT id, display_name, billing_email, COALESCE(user_id, ''),
		       COALESCE(lago_customer_id, ''), COALESCE(stripe_customer_id, ''),
		       created_at, updated_at
		FROM accounts WHERE stripe_customer_id = $1`
	acc := &domain.Account{}
	err := r.pool.QueryRow(ctx, q, stripeCustomerID).Scan(
		&acc.ID, &acc.DisplayName, &acc.BillingEmail, &acc.UserID,
		&acc.LagoCustomerID, &acc.StripeCustomerID, &acc.CreatedAt, &acc.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, apperrors.New(apperrors.ErrCodeNotFound, "account not found for stripe_customer_id "+stripeCustomerID)
	}
	if err != nil {
		return nil, fmt.Errorf("find account by stripe_customer_id: %w", err)
	}
	return acc, nil
}

// probeLagoCustomerIDSQL is the shared SELECT both the initial probe
// and the post-race re-probe use. Declared at package scope so both
// helpers key off the same string literal.
const probeLagoCustomerIDSQL = `SELECT COALESCE(lago_customer_id, '') FROM accounts WHERE id = $1`

// AttachLagoCustomer stores lagoCustomerID on accountID via a
// conditional UPDATE: it moves NULL to lagoCustomerID in one shot and
// reports whether a row changed. A repeat call with the same value is
// a no-op. A different value returns ErrCodeConflict so the sync
// layer never silently clobbers a prior attach.
func (r *AccountRepository) AttachLagoCustomer(ctx context.Context, accountID, lagoCustomerID string) error {
	if err := validateAttachLagoInput(accountID, lagoCustomerID); err != nil {
		return err
	}
	existing, err := r.probeLagoCustomerID(ctx, accountID)
	if err != nil {
		return err
	}
	if decided, err := decideAttachLago(existing, lagoCustomerID); decided {
		return err
	}
	const upd = `UPDATE accounts SET lago_customer_id = $2, updated_at = now() WHERE id = $1 AND lago_customer_id IS NULL`
	tag, err := r.pool.Exec(ctx, upd, accountID, lagoCustomerID)
	if err != nil {
		return fmt.Errorf("attach lago_customer_id: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return r.resolveAttachLagoRace(ctx, accountID, lagoCustomerID)
	}
	return nil
}

// validateAttachLagoInput enforces the wire-boundary shape rules so
// AttachLagoCustomer stays within the project's gocyclo budget.
func validateAttachLagoInput(accountID, lagoCustomerID string) error {
	if accountID == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "account_id is required")
	}
	if lagoCustomerID == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "lago_customer_id is required")
	}
	return nil
}

// probeLagoCustomerID returns the account's current lago_customer_id
// ("" when NULL) or an error. ErrCodeNotFound surfaces when the
// account row itself is missing.
func (r *AccountRepository) probeLagoCustomerID(ctx context.Context, accountID string) (string, error) {
	var existing string
	err := r.pool.QueryRow(ctx, probeLagoCustomerIDSQL, accountID).Scan(&existing)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", apperrors.New(apperrors.ErrCodeNotFound, "account not found: "+accountID)
	}
	if err != nil {
		return "", fmt.Errorf("probe account for attach: %w", err)
	}
	return existing, nil
}

// decideAttachLago collapses the three idempotency branches into one
// boolean + error pair: decided=true means the caller has a final
// answer (nil for no-op match, ErrCodeConflict for different id);
// decided=false means the UPDATE should run.
func decideAttachLago(existing, lagoCustomerID string) (bool, error) {
	if existing == lagoCustomerID {
		return true, nil
	}
	if existing != "" {
		return true, apperrors.New(apperrors.ErrCodeConflict,
			"account already attached to a different lago_customer_id")
	}
	return false, nil
}

// resolveAttachLagoRace re-probes after an UPDATE that touched zero
// rows and decides between success (a concurrent writer set the same
// id we wanted) and ErrCodeConflict (concurrent writer set a
// different id).
func (r *AccountRepository) resolveAttachLagoRace(ctx context.Context, accountID, lagoCustomerID string) error {
	var now string
	if err := r.pool.QueryRow(ctx, probeLagoCustomerIDSQL, accountID).Scan(&now); err != nil {
		return fmt.Errorf("re-probe after race: %w", err)
	}
	if now == lagoCustomerID {
		return nil
	}
	return apperrors.New(apperrors.ErrCodeConflict,
		"account attached to a different lago_customer_id by a concurrent writer")
}

// validateShellInput enforces wire-boundary shape rules so
// UpsertShellAccountByStripeCustomer stays under the gocyclo budget.
func validateShellInput(stripeCustomerID, displayName, billingEmail string) error {
	if stripeCustomerID == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "stripe_customer_id is required")
	}
	if displayName == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "display_name is required")
	}
	if billingEmail == "" {
		return apperrors.New(apperrors.ErrCodeBadRequest, "billing_email is required")
	}
	return nil
}

// FindSeat returns the seat identified by (accountID, userID) or a
// not-found error. Callers use this before Remove so the application
// layer can distinguish "no such seat" (404) from "requester lacks
// the role to remove it" (403).
func (r *AccountRepository) FindSeat(ctx context.Context, accountID, userID string) (*domain.Seat, error) {
	const q = `
		SELECT id, account_id, user_id, role, created_at, updated_at
		FROM account_seats
		WHERE account_id = $1 AND user_id = $2`
	var (
		s    domain.Seat
		role string
	)
	err := r.pool.QueryRow(ctx, q, accountID, userID).Scan(
		&s.ID, &s.AccountID, &s.UserID, &role, &s.CreatedAt, &s.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, apperrors.New(apperrors.ErrCodeNotFound, "seat not found")
	}
	if err != nil {
		return nil, fmt.Errorf("find seat: %w", err)
	}
	s.Role = domain.Role(role)
	return &s, nil
}

// SwapOwner atomically demotes the current owner (oldOwnerUserID) to
// admin and promotes newOwnerUserID to owner within accountID. Both
// UPDATEs run inside a single transaction — a mid-transfer crash
// leaves the account with its original owner, never with two owners
// or two admins.
//
// The demote UPDATE has an explicit role='owner' predicate so a stale
// caller (an operator racing another transfer) surfaces as an
// affected-rows check rather than silently promoting a second owner.
func (r *AccountRepository) SwapOwner(ctx context.Context, accountID, oldOwnerUserID, newOwnerUserID string) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin swap-owner tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	demoteTag, err := tx.Exec(ctx,
		`UPDATE account_seats SET role = 'admin', updated_at = now()
		 WHERE account_id = $1 AND user_id = $2 AND role = 'owner'`,
		accountID, oldOwnerUserID,
	)
	if err != nil {
		return fmt.Errorf("demote current owner: %w", err)
	}
	if demoteTag.RowsAffected() == 0 {
		return apperrors.New(apperrors.ErrCodeConflict, "current-owner role mismatch or seat missing")
	}

	promoteTag, err := tx.Exec(ctx,
		`UPDATE account_seats SET role = 'owner', updated_at = now()
		 WHERE account_id = $1 AND user_id = $2`,
		accountID, newOwnerUserID,
	)
	if err != nil {
		return fmt.Errorf("promote new owner: %w", err)
	}
	if promoteTag.RowsAffected() == 0 {
		return apperrors.New(apperrors.ErrCodeNotFound, "target seat not found")
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit swap-owner tx: %w", err)
	}
	return nil
}

// Remove deletes the seat identified by (accountID, userID). Returns
// ErrCodeNotFound when RowsAffected is 0 so a repeat call (idempotent
// retry) surfaces distinctly from other failures.
func (r *AccountRepository) Remove(ctx context.Context, accountID, userID string) error {
	tag, err := r.pool.Exec(ctx,
		`DELETE FROM account_seats WHERE account_id = $1 AND user_id = $2`,
		accountID, userID,
	)
	if err != nil {
		return fmt.Errorf("remove seat: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return apperrors.New(apperrors.ErrCodeNotFound, "seat not found")
	}
	return nil
}

// SeatAllowance returns the seat allowance for accountID's active
// plan. When the account has no active account_plans row (never
// subscribed, or the subscription ended and no new one has started),
// returns the personal-account default of 1 — matches the semantics
// of the in-memory adapter and lets fresh personal accounts still
// receive a POST /accounts/{id}/invites response of "seat limit
// reached, upgrade your plan" rather than an infrastructure error.
//
// "Active" plan means an account_plans row where valid_until IS NULL.
// If more than one active row exists (should not, but a bug upstream
// could produce it) we pick the highest seat_allowance — fail
// permissively so a user is never locked out by an accounting glitch.
func (r *AccountRepository) SeatAllowance(ctx context.Context, accountID string) (int, error) {
	const q = `
		SELECT COALESCE(MAX(p.seat_allowance), 1)
		FROM account_plans ap
		JOIN plans p ON p.id = ap.plan_id
		WHERE ap.account_id = $1 AND ap.valid_until IS NULL`
	var n int
	if err := r.pool.QueryRow(ctx, q, accountID).Scan(&n); err != nil {
		return 0, fmt.Errorf("seat allowance: %w", err)
	}
	return n, nil
}

// ListByUserID returns every seat userID occupies joined against the
// seat's account and (LEFT JOIN) the account's currently-active plan.
// "Currently active" means account_plans.valid_until IS NULL — the
// same predicate SeatAllowance uses. Rows are ordered by seat
// created_at ascending so callers see a stable listing.
//
// The join is materialised here (rather than fanning out per-account
// plan lookups in the application layer) so login-ui gets its switcher
// data in one round-trip. Multiple currently-active plans on the same
// account (should not happen; a bug upstream could produce it) will
// duplicate the row — the query does not attempt to reconcile because
// the invariant is enforced at write time by whatever wires
// account_plans; failing loudly here would mask the upstream bug.
func (r *AccountRepository) ListByUserID(ctx context.Context, userID string) ([]domain.UserSeatSummary, error) {
	const q = `
		SELECT s.id,
		       a.id,
		       a.display_name,
		       s.role,
		       p.id,
		       p.code,
		       p.display_name
		FROM account_seats s
		JOIN accounts a ON a.id = s.account_id
		LEFT JOIN account_plans ap
		       ON ap.account_id = a.id AND ap.valid_until IS NULL
		LEFT JOIN plans p ON p.id = ap.plan_id
		WHERE s.user_id = $1
		ORDER BY s.created_at`
	rows, err := r.pool.Query(ctx, q, userID)
	if err != nil {
		return nil, fmt.Errorf("list user seats: %w", err)
	}
	defer rows.Close()

	var out []domain.UserSeatSummary
	for rows.Next() {
		var (
			row             domain.UserSeatSummary
			role            string
			planID          *string
			planCode        *string
			planDisplayName *string
		)
		if err := rows.Scan(
			&row.SeatID, &row.AccountID, &row.AccountDisplayName, &role,
			&planID, &planCode, &planDisplayName,
		); err != nil {
			return nil, fmt.Errorf("scan user seat: %w", err)
		}
		row.Role = domain.Role(role)
		if planID != nil {
			row.Plan = &domain.PlanSummary{
				ID:          *planID,
				Code:        derefOrEmpty(planCode),
				DisplayName: derefOrEmpty(planDisplayName),
			}
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// derefOrEmpty returns *s or "" for nil. Extracted so ListByUserID's
// scan-then-project block stays readable.
func derefOrEmpty(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// ListByAccount returns the seats attached to accountID. Empty slice
// (not an error) when accountID is unknown.
func (r *AccountRepository) ListByAccount(ctx context.Context, accountID string) ([]domain.Seat, error) {
	const q = `
		SELECT id, account_id, user_id, role, created_at, updated_at
		FROM account_seats WHERE account_id = $1
		ORDER BY created_at`
	rows, err := r.pool.Query(ctx, q, accountID)
	if err != nil {
		return nil, fmt.Errorf("list seats: %w", err)
	}
	defer rows.Close()

	var seats []domain.Seat
	for rows.Next() {
		var s domain.Seat
		var role string
		if err := rows.Scan(&s.ID, &s.AccountID, &s.UserID, &role, &s.CreatedAt, &s.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan seat: %w", err)
		}
		s.Role = domain.Role(role)
		seats = append(seats, s)
	}
	return seats, rows.Err()
}
