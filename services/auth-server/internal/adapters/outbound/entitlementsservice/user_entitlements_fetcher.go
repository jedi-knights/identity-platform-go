package entitlementsservice

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/jedi-knights/go-platform/apperrors"

	"github.com/ocrosby/identity-platform-go/services/auth-server/internal/domain"
	"github.com/ocrosby/identity-platform-go/services/auth-server/internal/ports"
)

// Compile-time interface check — UserEntitlementsFetcher satisfies
// the outbound port the AuthorizationCode strategy depends on for
// ADR-0028 Decision 2 claim enrichment.
var _ ports.UserEntitlementsFetcher = (*UserEntitlementsFetcher)(nil)

// appEntitlement mirrors entitlements-service's appEntitlementDTO
// (services/entitlements-service internal/adapters/inbound/http/
// list_user_entitlements_handler.go). The decode shape stays local to
// this adapter so a wire-schema change in entitlements-service is a
// one-file edit here, not a ripple across the token-issuance path.
type appEntitlement struct {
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

// listEntitlementsResponse mirrors entitlements-service's
// listEntitlementsResponse — { user_id, apps: { code: ent } }.
type listEntitlementsResponse struct {
	UserID string                    `json:"user_id"`
	Apps   map[string]appEntitlement `json:"apps"`
}

// UserEntitlementsFetcher implements ports.UserEntitlementsFetcher by
// calling entitlements-service GET /users/{user_id}/entitlements. The
// adapter re-keys the response by application code into the domain
// type the strategy stamps on IDTokenIssuance.
type UserEntitlementsFetcher struct {
	baseURL    string
	httpClient *http.Client
}

// NewUserEntitlementsFetcher returns a UserEntitlementsFetcher that
// calls the given entitlements-service base URL. baseURL must be the
// schemed root with no trailing slash — fmt.Sprintf below composes
// the path verbatim.
func NewUserEntitlementsFetcher(baseURL string, httpClient *http.Client) *UserEntitlementsFetcher {
	return &UserEntitlementsFetcher{baseURL: baseURL, httpClient: httpClient}
}

// GetUserEntitlements fetches the per-app entitlement projection and
// returns it as a map keyed by application code. Empty map (nil
// error) when the user has no entitlements — the strategy treats
// this as the "no claim" signal and the field omitempty's away on
// the wire.
//
// A non-nil error is a fetch failure (transport / non-2xx / decode);
// the caller logs and issues the token without the claim rather than
// coupling token issuance to entitlements-service availability,
// matching the UserPlansFetcher non-fatal fallback.
//
// The interim RBAC bridge on entitlements-service requires the
// X-Requester-User-ID header to match the path {user_id}. Auth-server
// sends the header set to userID — auth-server is trusted
// infrastructure speaking on the user's behalf.
func (f *UserEntitlementsFetcher) GetUserEntitlements(ctx context.Context, userID string) (_ map[string]domain.EntitlementClaim, retErr error) {
	if userID == "" {
		return nil, apperrors.New(apperrors.ErrCodeBadRequest, "userID is required")
	}
	resp, err := f.doGet(ctx, userID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := resp.Body.Close(); cerr != nil && retErr == nil {
			retErr = apperrors.Wrap(apperrors.ErrCodeInternal, "closing user-entitlements response", cerr)
		}
	}()
	return decodeEntitlements(resp)
}

// doGet issues the GET and surfaces transport / status errors.
// Returns the response only when StatusCode == 200; callers must
// close the body.
func (f *UserEntitlementsFetcher) doGet(ctx context.Context, userID string) (*http.Response, error) {
	url := fmt.Sprintf("%s/users/%s/entitlements", f.baseURL, userID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, apperrors.Wrap(apperrors.ErrCodeInternal, "building user-entitlements request", err)
	}
	req.Header.Set("X-Requester-User-ID", userID)
	resp, err := f.httpClient.Do(req)
	if err != nil {
		return nil, apperrors.Wrap(apperrors.ErrCodeInternal, "fetching user entitlements", err)
	}
	if resp.StatusCode != http.StatusOK {
		// Drain + close so the connection returns to the pool.
		_ = resp.Body.Close()
		return nil, apperrors.New(apperrors.ErrCodeInternal,
			fmt.Sprintf("user-entitlements returned status %d", resp.StatusCode))
	}
	return resp, nil
}

// decodeEntitlements reads the JSON body and projects it into the
// domain map. Returns nil (not an empty map) when the user has zero
// entitlements so the caller can tell "unwired fetcher" from "wired
// fetcher, no apps" by whether an error was returned — both omit the
// claim.
func decodeEntitlements(resp *http.Response) (map[string]domain.EntitlementClaim, error) {
	var body listEntitlementsResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, apperrors.Wrap(apperrors.ErrCodeInternal, "decoding user-entitlements response", err)
	}
	if len(body.Apps) == 0 {
		return nil, nil
	}
	out := make(map[string]domain.EntitlementClaim, len(body.Apps))
	for code, ent := range body.Apps {
		dto := domain.EntitlementClaim{
			Status:             ent.Status,
			PlanCode:           ent.PlanCode,
			Tier:               ent.Tier,
			AccountID:          ent.AccountID,
			SeatID:             ent.SeatID,
			Bundles:            append([]string(nil), ent.Bundles...),
			LagoSubscriptionID: ent.LagoSubscriptionID,
		}
		if ent.TrialEndsAt != nil {
			dto.TrialEndsAt = *ent.TrialEndsAt
		}
		out[code] = dto
	}
	return out, nil
}
