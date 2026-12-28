package http

import (
	"net/http"
	"strings"

	"github.com/jedi-knights/go-platform/apperrors"

	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/domain"
)

// appCodeCategoryPrefix is the "<category>:" prefix stored on
// resources.code (e.g. "app:aurora"). The seed catalog denormalises
// resources.category into the code for grep-ability inside the DB,
// but the on-the-wire claim key is just the app name ("aurora"),
// matching ADR-0028's shape and what auth-server stamps into the
// ID token's `entitlements` claim.
const appCodeCategoryPrefix = "app:"

// appEntitlementDTO is the wire shape of one per-(user × app)
// entitlement. Matches the fields auth-server stamps into the ID
// token's entitlements claim so the claim-reading side-channel code
// path can decode this directly.
//
// trial_ends_at is a pointer so it serialises as `null` when the row
// has no trial (plan.trial_days == 0 at activation) rather than
// echoing the zero time. bundles is always an array (possibly empty)
// so consumers can `for b of bundles` without a null guard.
type appEntitlementDTO struct {
	AppCode            string   `json:"app_code"`
	AccountID          string   `json:"account_id"`
	SeatID             string   `json:"seat_id"`
	PlanCode           string   `json:"plan_code"`
	Tier               string   `json:"tier"`
	Status             string   `json:"status"`
	TrialEndsAt        *string  `json:"trial_ends_at"`
	LagoSubscriptionID string   `json:"lago_subscription_id"`
	Bundles            []string `json:"bundles"`
}

// listEntitlementsResponse wraps the apps array in an object so a
// future extension (meta, cursor) does not require a breaking shape
// change. Keyed by AppCode for O(1) lookup by the claim-enricher.
type listEntitlementsResponse struct {
	UserID string                       `json:"user_id"`
	Apps   map[string]appEntitlementDTO `json:"apps"`
}

// ListUserEntitlements handles GET /users/{user_id}/entitlements.
//
// Returns the per-app entitlement projection auth-server reads at
// token-issuance time to enrich the ID token's `entitlements` claim
// (ADR-0028 Decision 2 — hybrid check location). Status is derived in
// the application layer via [domain.ComputeEntitlementStatus] so the
// trial boundary is evaluated at exactly one point.
//
// Status codes:
//   - 200 OK — apps map (possibly empty)
//   - 400 Bad Request — missing path {user_id} or missing X-Requester-User-ID header
//   - 403 Forbidden — requester does not match {user_id}
//   - 500 Internal Server Error — anything unexpected
//
// Requester header is the same interim bridge ListUserSeats uses —
// auth-server JWT integration will replace it with a validated claim.
//
// @Summary      List per-app entitlements for a user
// @Description  Returns one entry per app the user has access to, with the computed trialing/trial_expired/active status. auth-server reads this to enrich the ID token's entitlements claim.
// @Tags         users
// @Produce      json
// @Param        user_id              path    string  true  "User ID"
// @Param        X-Requester-User-ID  header  string  true  "Requester user ID (must equal path user_id)"
// @Success      200  {object}  listEntitlementsResponse
// @Failure      400  {object}  map[string]string
// @Failure      403  {object}  map[string]string
// @Router       /users/{user_id}/entitlements [get]
func (h *Handler) ListUserEntitlements(w http.ResponseWriter, r *http.Request) {
	userID := r.PathValue("user_id")
	if userID == "" {
		writeError(w, h.logger, http.StatusBadRequest, "invalid_request", "user_id path parameter is required")
		return
	}
	requester := r.Header.Get(requesterHeader)
	if requester == "" {
		writeError(w, h.logger, http.StatusBadRequest, "invalid_request", requesterHeader+" header is required")
		return
	}
	if requester != userID {
		writeAppError(w, h.logger, apperrors.New(apperrors.ErrCodeForbidden, "requester may only list own entitlements"))
		return
	}
	rows, err := h.accounts.ListEntitlementsForUser(r.Context(), userID)
	if err != nil {
		writeAppError(w, h.logger, err)
		return
	}
	writeJSON(w, http.StatusOK, listEntitlementsResponse{
		UserID: userID,
		Apps:   toAppEntitlementDTOs(rows),
	})
}

// toAppEntitlementDTOs projects the domain rows to the wire map.
// Extracted so ListUserEntitlements stays within the gocyclo budget.
// RFC 3339 time formatting mirrors the rest of the service's JSON
// surface (same format used by account_created and plan_activated
// audit events).
func toAppEntitlementDTOs(rows []domain.AppEntitlement) map[string]appEntitlementDTO {
	out := make(map[string]appEntitlementDTO, len(rows))
	for _, r := range rows {
		key := strings.TrimPrefix(r.AppCode, appCodeCategoryPrefix)
		dto := appEntitlementDTO{
			AppCode:            key,
			AccountID:          r.AccountID,
			SeatID:             r.SeatID,
			PlanCode:           r.PlanCode,
			Tier:               r.Tier,
			Status:             string(r.Status),
			LagoSubscriptionID: r.LagoSubscriptionID,
			Bundles:            append([]string(nil), r.Bundles...),
		}
		if dto.Bundles == nil {
			dto.Bundles = []string{}
		}
		if r.TrialEndsAt != nil {
			s := r.TrialEndsAt.UTC().Format("2006-01-02T15:04:05.000Z")
			dto.TrialEndsAt = &s
		}
		out[key] = dto
	}
	return out
}
