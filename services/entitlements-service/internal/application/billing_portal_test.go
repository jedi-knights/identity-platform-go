package application_test

import (
	"context"
	"errors"
	"testing"

	"github.com/jedi-knights/go-platform/apperrors"
	"github.com/jedi-knights/go-platform/audit"

	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/adapters/outbound/memory"
	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/application"
	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/ports"
)

// stubLago is a programmable ports.LagoClient. Records every call the
// use case makes so the test can pin the exact arguments EnsureBilling-
// Portal forwarded to Lago.
type stubLago struct {
	upsertCustomerID  string
	upsertCustomerErr error
	portalURL         string
	portalErr         error

	// Captured arguments
	upsertCalls int
	portalCalls int
	lastExtID   string
}

func (s *stubLago) UpsertCustomer(_ context.Context, extID, _, _ string) (string, error) {
	s.upsertCalls++
	s.lastExtID = extID
	return s.upsertCustomerID, s.upsertCustomerErr
}

func (s *stubLago) UpsertSubscription(context.Context, ports.UpsertSubscriptionInput) (string, error) {
	return "", nil
}

func (s *stubLago) GeneratePortalURL(_ context.Context, extID string) (string, error) {
	s.portalCalls++
	s.lastExtID = extID
	return s.portalURL, s.portalErr
}

func newSvcForPortal(t *testing.T, lago ports.LagoClient) (*application.AccountService, *memory.AccountRepository, string) {
	t.Helper()
	repo := memory.NewAccountRepository()
	svc := application.NewAccountService(repo).
		WithAudit(audit.New(&captureSink{}), "entitlements-service")
	if lago != nil {
		svc = svc.WithLago(lago)
	}
	accID := account(t, svc, "u-portal", "portal@example.com")
	return svc, repo, accID
}

func TestEnsureBillingPortal_UnwiredLagoSurfaces503(t *testing.T) {
	// Arrange — no WithLago call.
	svc, _, _ := newSvcForPortal(t, nil)

	// Act
	_, err := svc.EnsureBillingPortal(context.Background(), "u-portal")

	// Assert
	if err == nil {
		t.Fatal("expected error when Lago client is unwired")
	}
	var app *apperrors.AppError
	if !errors.As(err, &app) || app.Code() != apperrors.ErrCodeUnavailable {
		t.Errorf("err code = %+v, want ErrCodeUnavailable", err)
	}
}

// assertFirstPortalResult pins every post-condition of a successful
// first-call EnsureBillingPortal. Extracted so the parent test stays
// inside the gocyclo budget while still asserting on each outcome.
func assertFirstPortalResult(
	t *testing.T, repo *memory.AccountRepository,
	fake *stubLago, res *application.EnsureBillingPortalResult, accID string,
) {
	t.Helper()
	if res.PortalURL != "https://lago.test/portal/acc?token=sig" {
		t.Errorf("PortalURL = %q, want https://lago.test/portal/acc?token=sig", res.PortalURL)
	}
	if res.LagoCustomerID != "lago-xyz" || !res.CustomerCreated {
		t.Errorf("result = %+v, want LagoCustomerID=lago-xyz CustomerCreated=true", res)
	}
	acc, err := repo.FindByUserID(context.Background(), "u-portal")
	if err != nil {
		t.Fatalf("FindByUserID: %v", err)
	}
	if acc.LagoCustomerID != "lago-xyz" {
		t.Errorf("stored LagoCustomerID = %q, want lago-xyz", acc.LagoCustomerID)
	}
	if fake.lastExtID != accID {
		t.Errorf("Lago called with external id %q, want %q", fake.lastExtID, accID)
	}
}

func TestEnsureBillingPortal_FirstCallUpsertsCustomerAndAttaches(t *testing.T) {
	// Arrange
	fake := &stubLago{
		upsertCustomerID: "lago-xyz",
		portalURL:        "https://lago.test/portal/acc?token=sig",
	}
	svc, repo, accID := newSvcForPortal(t, fake)

	// Act
	res, err := svc.EnsureBillingPortal(context.Background(), "u-portal")

	// Assert
	if err != nil {
		t.Fatalf("EnsureBillingPortal: %v", err)
	}
	assertFirstPortalResult(t, repo, fake, res, accID)
}

func TestEnsureBillingPortal_RepeatCallDoesNotReattach(t *testing.T) {
	// Arrange — first call attaches; second call should reuse.
	fake := &stubLago{
		upsertCustomerID: "lago-xyz",
		portalURL:        "https://lago.test/first",
	}
	svc, _, _ := newSvcForPortal(t, fake)
	if _, err := svc.EnsureBillingPortal(context.Background(), "u-portal"); err != nil {
		t.Fatalf("first call: %v", err)
	}
	// Flip the stub's portal URL to confirm the use case fetches fresh.
	fake.portalURL = "https://lago.test/second"

	// Act
	res, err := svc.EnsureBillingPortal(context.Background(), "u-portal")

	// Assert
	if err != nil {
		t.Fatalf("second call: %v", err)
	}
	if res.CustomerCreated {
		t.Error("CustomerCreated must be false on replay (customer already attached)")
	}
	if res.PortalURL != "https://lago.test/second" {
		t.Errorf("PortalURL = %q, want fresh URL from second call", res.PortalURL)
	}
	if fake.portalCalls != 2 {
		t.Errorf("GeneratePortalURL calls = %d, want 2 (always fetch fresh URL)", fake.portalCalls)
	}
}

func TestEnsureBillingPortal_LagoUpsertErrorSurfaces(t *testing.T) {
	// Arrange
	fake := &stubLago{upsertCustomerErr: errors.New("simulated lago outage")}
	svc, _, _ := newSvcForPortal(t, fake)

	// Act
	_, err := svc.EnsureBillingPortal(context.Background(), "u-portal")

	// Assert
	if err == nil {
		t.Fatal("expected error when Lago upsert fails")
	}
}

func TestEnsureBillingPortal_MissingAccountSurfaces(t *testing.T) {
	// Arrange — Lago is wired but the user never registered.
	fake := &stubLago{upsertCustomerID: "lago-x", portalURL: "https://lago.test/p"}
	repo := memory.NewAccountRepository()
	svc := application.NewAccountService(repo).
		WithAudit(audit.New(&captureSink{}), "entitlements-service").
		WithLago(fake)

	// Act
	_, err := svc.EnsureBillingPortal(context.Background(), "u-ghost")

	// Assert
	if err == nil {
		t.Fatal("expected error when personal account is missing")
	}
}

func TestEnsureBillingPortal_EmptyUserIDRejected(t *testing.T) {
	// Arrange
	fake := &stubLago{upsertCustomerID: "lago-x", portalURL: "https://lago.test/p"}
	svc, _, _ := newSvcForPortal(t, fake)

	// Act
	_, err := svc.EnsureBillingPortal(context.Background(), "")

	// Assert
	if err == nil {
		t.Fatal("expected error on empty user_id")
	}
}
