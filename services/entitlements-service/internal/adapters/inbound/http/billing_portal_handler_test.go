package http

import (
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
	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/ports"
)

// fakeLago is a canned-URL stub for handler tests. The application-
// layer tests exercise the orchestration — here we care about the
// handler's wire behaviour only.
type fakeLago struct {
	portalURL string
	portalErr error
}

func (f fakeLago) UpsertCustomer(context.Context, string, string, string) (string, error) {
	return "lago-abc", nil
}

func (f fakeLago) UpsertSubscription(context.Context, ports.UpsertSubscriptionInput) (string, error) {
	return "", nil
}

func (f fakeLago) GeneratePortalURL(context.Context, string) (string, error) {
	return f.portalURL, f.portalErr
}

func newBillingPortalHandler(t *testing.T, withLago bool) (*Handler, *memory.AccountRepository) {
	t.Helper()
	repo := memory.NewAccountRepository()
	accSvc := application.NewAccountService(repo).
		WithAudit(audit.New(noopSink{}), "entitlements-service").
		WithPlans(repo)
	if withLago {
		accSvc = accSvc.WithLago(fakeLago{portalURL: "https://lago.test/portal/acc?token=sig"})
	}
	invSvc := application.NewInviteService(
		repo, &fakeInviteRepoForHandlerConstruction{}, &fakeEmailForHandlerConstruction{},
		application.InviteConfig{TTL: 24, SignupURLPattern: "https://example.com/{{token}}"},
	)
	return NewHandler(accSvc, invSvc, testutil.NewTestLogger()), repo
}

func doBillingPortal(t *testing.T, h *Handler, userID, requester string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/users/"+userID+"/billing-portal", nil)
	req.SetPathValue("user_id", userID)
	if requester != "" {
		req.Header.Set(requesterHeader, requester)
	}
	w := httptest.NewRecorder()
	h.BillingPortal(w, req)
	return w
}

// seedPersonalAccountForUser is parallel to seedPersonalAccount from
// auto_provision_handler_test.go — kept local so these tests do not
// depend on each other's fixture plumbing.
func seedPersonalAccountForUser(t *testing.T, repo *memory.AccountRepository, userID string) *domain.Account {
	t.Helper()
	acc, err := repo.UpsertPersonalAccount(context.Background(), userID, userID+"@example.com")
	if err != nil {
		t.Fatalf("seed personal account: %v", err)
	}
	return acc
}

func TestBillingPortal_ReturnsPortalURL(t *testing.T) {
	// Arrange
	h, repo := newBillingPortalHandler(t, true)
	seedPersonalAccountForUser(t, repo, "u-1")

	// Act
	w := doBillingPortal(t, h, "u-1", "u-1")

	// Assert
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", w.Code, w.Body.String())
	}
	var body billingPortalResponse
	if err := json.NewDecoder(w.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body.PortalURL != "https://lago.test/portal/acc?token=sig" {
		t.Errorf("portal_url = %q, want https://lago.test/portal/acc?token=sig", body.PortalURL)
	}
}

func TestBillingPortal_MissingRequesterHeader_Returns400(t *testing.T) {
	h, _ := newBillingPortalHandler(t, true)
	w := doBillingPortal(t, h, "u-1", "")
	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", w.Code)
	}
}

func TestBillingPortal_RequesterMismatch_Returns403(t *testing.T) {
	h, _ := newBillingPortalHandler(t, true)
	w := doBillingPortal(t, h, "u-1", "u-99")
	if w.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", w.Code)
	}
}

func TestBillingPortal_UnwiredLagoReturns503(t *testing.T) {
	// Arrange — no WithLago at construction so the use case returns
	// ErrCodeUnavailable, which writeAppError should map to 503.
	h, repo := newBillingPortalHandler(t, false)
	seedPersonalAccountForUser(t, repo, "u-1")

	// Act
	w := doBillingPortal(t, h, "u-1", "u-1")

	// Assert
	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503: %s", w.Code, w.Body.String())
	}
}
