package http

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jedi-knights/go-platform/audit"
	"github.com/jedi-knights/go-platform/testutil"

	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/adapters/outbound/memory"
	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/application"
	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/domain"
)

// noopSink is the minimum audit.Sink the http-layer tests need; drops
// every event. Package-local so this file does not import the
// application package's captureSink.
type noopSink struct{}

func (noopSink) Sink(_ context.Context, _ audit.Event) error { return nil }

// newAutoProvHandler wires a Handler against an in-memory repo seeded
// with one auto-provision-flagged plan.
func newAutoProvHandler(t *testing.T) *Handler {
	t.Helper()
	repo := memory.NewAccountRepository()
	repo.AddPlan(domain.Plan{
		ID: "plan-aurora-pro", Code: "aurora-pro",
		DisplayName: "Aurora Pro", Tier: "addon", SeatAllowance: 1,
		TrialDays: 7, AutoProvisionOnSignup: true,
	})
	accSvc := application.NewAccountService(repo).
		WithAudit(audit.New(noopSink{}), "entitlements-service").
		WithPlans(repo)
	invSvc := application.NewInviteService(
		repo, &fakeInviteRepoForHandlerConstruction{}, &fakeEmailForHandlerConstruction{},
		application.InviteConfig{TTL: 24, SignupURLPattern: "https://example.com/{{token}}"},
	)
	return NewHandler(accSvc, invSvc, testutil.NewTestLogger())
}

func doAutoProv(t *testing.T, h *Handler, userID, requester string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/users/"+userID+"/auto-provision", nil)
	req.SetPathValue("user_id", userID)
	if requester != "" {
		req.Header.Set(requesterHeader, requester)
	}
	w := httptest.NewRecorder()
	h.AutoProvisionUser(w, req)
	return w
}

// seedPersonalAccount creates the personal account for userID through
// the public HTTP endpoint so AutoProvisionDefaultPlans' FindByUserID
// lookup succeeds.
func seedPersonalAccount(t *testing.T, h *Handler, userID string) {
	t.Helper()
	body := []byte(`{"user_id":"` + userID + `","email":"` + userID + `@example.com"}`)
	req := httptest.NewRequest(http.MethodPost, "/accounts/personal", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.CreatePersonalAccount(w, req)
	if w.Code >= 300 {
		t.Fatalf("seed personal account: status %d: %s", w.Code, w.Body.String())
	}
}

func TestAutoProvisionUser_ActivatesFlaggedPlan(t *testing.T) {
	// Arrange
	h := newAutoProvHandler(t)
	seedPersonalAccount(t, h, "u-1")

	// Act
	w := doAutoProv(t, h, "u-1", "u-1")

	// Assert
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", w.Code, w.Body.String())
	}
	var body autoProvisionResponse
	if err := json.NewDecoder(w.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(body.Activated) != 1 || body.Activated[0] != "aurora-pro" {
		t.Errorf("Activated = %v, want [aurora-pro]", body.Activated)
	}
	if body.Skipped == nil {
		t.Error("Skipped is nil, want non-nil empty slice for wire shape")
	}
}

func TestAutoProvisionUser_MissingRequesterHeader_Returns400(t *testing.T) {
	h := newAutoProvHandler(t)
	w := doAutoProv(t, h, "u-1", "")
	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", w.Code)
	}
}

func TestAutoProvisionUser_RequesterMismatch_Returns403(t *testing.T) {
	h := newAutoProvHandler(t)
	w := doAutoProv(t, h, "u-1", "u-99")
	if w.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", w.Code)
	}
}

func TestAutoProvisionUser_MissingAccount_Returns404(t *testing.T) {
	// Arrange: no seedPersonalAccount, so the service's
	// FindByUserID returns ErrCodeNotFound.
	h := newAutoProvHandler(t)

	// Act
	w := doAutoProv(t, h, "u-ghost", "u-ghost")

	// Assert
	if w.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404: %s", w.Code, w.Body.String())
	}
}
