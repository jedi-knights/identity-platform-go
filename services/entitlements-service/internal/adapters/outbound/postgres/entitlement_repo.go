package postgres

import (
	"context"
	"fmt"

	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/domain"
	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/ports"
)

// Compile-time assertion that AccountRepository satisfies the
// entitlement port alongside its account/seat/plan hats.
var _ ports.EntitlementRepository = (*AccountRepository)(nil)

// ListAppEntitlementsByUser materialises the per-(user × app)
// projection the claim enrichment path needs. One SQL round-trip
// walks user → seats → account → active account_plan → plan →
// plan_bundles → bundles → bundle_resources → resources filtered
// to category='app', aggregating the bundles granted per app.
//
// Status is not computed at the DB — the derivation lives in
// [domain.ComputeEntitlementStatus] so the clock stays in the
// application layer. Rows returned here have Status empty.
//
// Ordered by AppCode so callers see a stable listing and the
// application layer does not have to sort.
func (r *AccountRepository) ListAppEntitlementsByUser(ctx context.Context, userID string) ([]domain.AppEntitlement, error) {
	if userID == "" {
		return nil, fmt.Errorf("list app entitlements by user: user_id is required")
	}
	const q = `
		SELECT r.code                                    AS app_code,
		       a.id                                      AS account_id,
		       s.id                                      AS seat_id,
		       p.code                                    AS plan_code,
		       p.tier                                    AS tier,
		       ap.trial_ends_at                          AS trial_ends_at,
		       COALESCE(ap.lago_subscription_id, '')     AS lago_subscription_id,
		       COALESCE(ap.lago_status, '')              AS lago_status,
		       ARRAY_AGG(DISTINCT b.code ORDER BY b.code) AS bundles
		FROM account_seats s
		JOIN accounts a           ON a.id = s.account_id
		JOIN account_plans ap     ON ap.account_id = a.id AND ap.valid_until IS NULL
		JOIN plans p              ON p.id = ap.plan_id
		JOIN plan_bundles pb      ON pb.plan_id = p.id
		JOIN bundles b            ON b.id = pb.bundle_id
		JOIN bundle_resources br  ON br.bundle_id = b.id
		JOIN resources r          ON r.id = br.resource_id AND r.category = 'app'
		WHERE s.user_id = $1
		GROUP BY r.code, a.id, s.id, p.code, p.tier,
		         ap.trial_ends_at, ap.lago_subscription_id, ap.lago_status
		ORDER BY r.code`
	rows, err := r.pool.Query(ctx, q, userID)
	if err != nil {
		return nil, fmt.Errorf("list app entitlements by user: %w", err)
	}
	defer rows.Close()

	var out []domain.AppEntitlement
	for rows.Next() {
		var ent domain.AppEntitlement
		if err := rows.Scan(
			&ent.AppCode, &ent.AccountID, &ent.SeatID,
			&ent.PlanCode, &ent.Tier,
			&ent.TrialEndsAt, &ent.LagoSubscriptionID, &ent.LagoStatus,
			&ent.Bundles,
		); err != nil {
			return nil, fmt.Errorf("scan app entitlement: %w", err)
		}
		out = append(out, ent)
	}
	return out, rows.Err()
}
