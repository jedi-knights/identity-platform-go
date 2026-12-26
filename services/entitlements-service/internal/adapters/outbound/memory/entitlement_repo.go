package memory

import (
	"context"
	"sort"

	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/domain"
	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/ports"
)

// Compile-time assertion that AccountRepository satisfies the
// entitlement read port alongside its other hats.
var _ ports.EntitlementRepository = (*AccountRepository)(nil)

// AddAppEntitlement seeds a per-user entitlement row for tests.
// The real plan-grants-bundles-grants-resources(app) join lives in
// the postgres adapter; the memory adapter accepts a pre-shaped
// fixture because it holds no bundle/resource catalog. Status is
// computed by the application layer from TrialEndsAt +
// LagoSubscriptionID + clock — tests should populate those fields
// and leave Status empty (the service fills it).
func (r *AccountRepository) AddAppEntitlement(userID string, ent domain.AppEntitlement) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.appEntitlements == nil {
		r.appEntitlements = make(map[string][]domain.AppEntitlement)
	}
	r.appEntitlements[userID] = append(r.appEntitlements[userID], ent)
}

// ListAppEntitlementsByUser returns the fixture-seeded entitlements
// for userID, sorted by AppCode so the memory impl matches the
// postgres adapter's stable ordering. Empty slice when the user has
// nothing seeded.
func (r *AccountRepository) ListAppEntitlementsByUser(_ context.Context, userID string) ([]domain.AppEntitlement, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rows := r.appEntitlements[userID]
	out := make([]domain.AppEntitlement, len(rows))
	copy(out, rows)
	sort.Slice(out, func(i, j int) bool { return out[i].AppCode < out[j].AppCode })
	return out, nil
}
