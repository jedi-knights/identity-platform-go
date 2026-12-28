package http

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jedi-knights/go-platform/testutil"

	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/adapters/outbound/memory"
	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/application"
	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/domain"
)

// newEntitlementsHandler wires a Handler against a fresh in-memory
// repo with the entitlement port attached and a frozen clock so the
// trialing-vs-active branching evaluates deterministically.
func newEntitlementsHandler(t *testing.T, now time.Time) (*Handler, *memory.AccountRepository) {
	t.Helper()
	repo := memory.NewAccountRepository()
	accSvc := application.NewAccountService(repo).
		WithEntitlements(repo).
		WithClock(func() time.Time { return now })
	invSvc := application.NewInviteService(
		repo, &fakeInviteRepoForHandlerConstruction{}, &fakeEmailForHandlerConstruction{},
		application.InviteConfig{TTL: 24, SignupURLPattern: "https://example.com/{{token}}"},
	)
	return NewHandler(accSvc, invSvc, testutil.NewTestLogger()), repo
}

func doListEntitlements(t *testing.T, h *Handler, userID, requester string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/users/"+userID+"/entitlements", nil)
	req.SetPathValue("user_id", userID)
	if requester != "" {
		req.Header.Set(requesterHeader, requester)
	}
	w := httptest.NewRecorder()
	h.ListUserEntitlements(w, req)
	return w
}

// decodeEntitlements200 fails the test unless the response is 200 OK
// with a decodable listEntitlementsResponse body. Extracted so each
// scenario's assertion loop stays under the gocyclo budget — the
// 200-or-fatal and decode-or-fatal branches would otherwise push
// every test over the cap.
func decodeEntitlements200(t *testing.T, w *httptest.ResponseRecorder) listEntitlementsResponse {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", w.Code, w.Body.String())
	}
	var body listEntitlementsResponse
	if err := json.NewDecoder(w.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return body
}

// appEntFromResponse returns the entitlement for appCode or fails.
func appEntFromResponse(t *testing.T, body listEntitlementsResponse, appCode string) appEntitlementDTO {
	t.Helper()
	ent, ok := body.Apps[appCode]
	if !ok {
		t.Fatalf("response missing %s entitlement: %+v", appCode, body.Apps)
	}
	return ent
}

func TestListUserEntitlements_TrialingRowSerializes(t *testing.T) {
	// Arrange
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	trialEnd := now.Add(7 * 24 * time.Hour)
	h, repo := newEntitlementsHandler(t, now)
	repo.AddAppEntitlement("u-1", domain.AppEntitlement{
		AppCode:     "aurora",
		AccountID:   "acc-1",
		SeatID:      "seat-1",
		PlanCode:    "aurora-pro",
		Tier:        "addon",
		TrialEndsAt: &trialEnd,
		Bundles:     []string{"aurora-core"},
	})

	// Act
	w := doListEntitlements(t, h, "u-1", "u-1")

	// Assert
	ent := appEntFromResponse(t, decodeEntitlements200(t, w), "aurora")
	if ent.Status != string(domain.EntitlementStatusTrialing) {
		t.Errorf("status = %q, want trialing", ent.Status)
	}
	if ent.TrialEndsAt == nil || *ent.TrialEndsAt != "2027-01-08T12:00:00.000Z" {
		t.Errorf("trial_ends_at = %v, want 2027-01-08T12:00:00.000Z", ent.TrialEndsAt)
	}
	if len(ent.Bundles) != 1 || ent.Bundles[0] != "aurora-core" {
		t.Errorf("bundles = %v, want [aurora-core]", ent.Bundles)
	}
}

func TestListUserEntitlements_TrialExpiredAfterClockAdvances(t *testing.T) {
	// Arrange
	trialEnd := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	later := trialEnd.Add(time.Nanosecond)
	h, repo := newEntitlementsHandler(t, later)
	repo.AddAppEntitlement("u-1", domain.AppEntitlement{
		AppCode:     "aurora",
		AccountID:   "acc-1",
		SeatID:      "seat-1",
		PlanCode:    "aurora-pro",
		Tier:        "addon",
		TrialEndsAt: &trialEnd,
	})

	// Act
	w := doListEntitlements(t, h, "u-1", "u-1")

	// Assert
	body := decodeEntitlements200(t, w)
	if body.Apps["aurora"].Status != string(domain.EntitlementStatusTrialExpired) {
		t.Errorf("status = %q, want trial_expired", body.Apps["aurora"].Status)
	}
}

// The seeded resources.code is "<category>:<name>" (e.g. "app:aurora")
// per aurora-catalog.sql, but the wire claim key is just the app
// name — auth-server stamps that bare key into the ID token and
// downstream apps read it that way. Verify the strip happens at the
// response boundary.
func TestListUserEntitlements_StripsAppCategoryPrefix(t *testing.T) {
	// Arrange
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	h, repo := newEntitlementsHandler(t, now)
	repo.AddAppEntitlement("u-1", domain.AppEntitlement{
		AppCode:   "app:aurora", // raw resource code, with category prefix
		AccountID: "acc-1",
		SeatID:    "seat-1",
		PlanCode:  "aurora-pro",
		Tier:      "addon",
	})

	// Act
	w := doListEntitlements(t, h, "u-1", "u-1")

	// Assert
	body := decodeEntitlements200(t, w)
	if _, ok := body.Apps["aurora"]; !ok {
		t.Fatalf("response missing stripped-key 'aurora'; apps = %+v", body.Apps)
	}
	if _, ok := body.Apps["app:aurora"]; ok {
		t.Errorf("response still carries unstripped 'app:aurora' key: %+v", body.Apps)
	}
	if got := body.Apps["aurora"].AppCode; got != "aurora" {
		t.Errorf("dto.AppCode = %q, want %q (nested field should match key)", got, "aurora")
	}
}

func TestListUserEntitlements_EmptyForUnknownUser(t *testing.T) {
	// Arrange
	h, _ := newEntitlementsHandler(t, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))

	// Act
	w := doListEntitlements(t, h, "u-none", "u-none")

	// Assert
	body := decodeEntitlements200(t, w)
	if len(body.Apps) != 0 {
		t.Errorf("apps = %+v, want empty", body.Apps)
	}
}

func TestListUserEntitlements_MissingRequesterHeader_Returns400(t *testing.T) {
	h, _ := newEntitlementsHandler(t, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))

	w := doListEntitlements(t, h, "u-1", "")

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", w.Code)
	}
}

func TestListUserEntitlements_RequesterMismatch_Returns403(t *testing.T) {
	h, _ := newEntitlementsHandler(t, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))

	w := doListEntitlements(t, h, "u-1", "u-99")

	if w.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", w.Code)
	}
}
