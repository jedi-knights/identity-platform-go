package application_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jedi-knights/go-platform/apperrors"
	"github.com/jedi-knights/go-platform/audit"

	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/adapters/outbound/memory"
	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/application"
	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/domain"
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

	upsertSubscriptionID  string
	upsertSubscriptionErr error

	// Captured arguments
	upsertCalls       int
	upsertSubCalls    int
	portalCalls       int
	lastExtID         string
	lastUpsertSubArgs ports.UpsertSubscriptionInput
}

func (s *stubLago) UpsertCustomer(_ context.Context, extID, _, _ string) (string, error) {
	s.upsertCalls++
	s.lastExtID = extID
	return s.upsertCustomerID, s.upsertCustomerErr
}

func (s *stubLago) UpsertSubscription(_ context.Context, in ports.UpsertSubscriptionInput) (string, error) {
	s.upsertSubCalls++
	s.lastUpsertSubArgs = in
	return s.upsertSubscriptionID, s.upsertSubscriptionErr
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

// newSvcForSubscriptionSync wires the AccountService like
// newSvcForPortal but also configures the plan repository and seeds
// an active account_plan for the user — the shape every billing-
// portal visit for a real signed-up user actually hits. Returns the
// seeded account_plan.id so tests can assert the exact external id
// EnsureBillingPortal forwarded to Lago.
func newSvcForSubscriptionSync(t *testing.T, lago ports.LagoClient) (*application.AccountService, *memory.AccountRepository, string, string) {
	t.Helper()
	repo := memory.NewAccountRepository()
	repo.AddPlan(domain.Plan{
		ID: "plan-aurora-pro", Code: "aurora-pro",
		DisplayName: "Aurora Pro", Tier: "addon", SeatAllowance: 1, TrialDays: 7,
	})
	svc := application.NewAccountService(repo).
		WithAudit(audit.New(&captureSink{}), "entitlements-service").
		WithPlans(repo).
		WithLago(lago)
	accID := account(t, svc, "u-portal", "portal@example.com")
	trialEnds := time.Now().Add(7 * 24 * time.Hour)
	validFrom := time.Now()
	row, _, err := repo.ActivateAccountPlan(context.Background(), ports.ActivateAccountPlanInput{
		AccountID:   accID,
		PlanID:      "plan-aurora-pro",
		ValidFrom:   validFrom,
		TrialEndsAt: &trialEnds,
	})
	if err != nil {
		t.Fatalf("seed account plan: %v", err)
	}
	return svc, repo, accID, row.ID
}

// The core gap this PR closes: EnsureBillingPortal's first call for
// an account with an active plan must UpsertSubscription on Lago
// (so the hosted portal has something to charge) and persist the
// external subscription id locally (so the Lago webhook handler can
// match inbound events). Without these two post-conditions, a user
// adds a card to a customer that has no subscription and nothing
// ever bills.
func TestEnsureBillingPortal_FirstCallUpsertsSubscriptionAndAttaches(t *testing.T) {
	// Arrange
	fake := &stubLago{
		upsertCustomerID:     "lago-cust",
		upsertSubscriptionID: "lago-sub-uuid-ignored",
		portalURL:            "https://lago.test/portal/acc?token=sig",
	}
	svc, repo, accID, apID := newSvcForSubscriptionSync(t, fake)

	// Act
	if _, err := svc.EnsureBillingPortal(context.Background(), "u-portal"); err != nil {
		t.Fatalf("EnsureBillingPortal: %v", err)
	}

	// Assert
	assertSubscriptionSynced(t, fake, repo, accID, apID)
}

// assertSubscriptionSynced pins every post-condition of a first-call
// subscription sync. Extracted so the parent test stays inside the
// gocyclo budget while still asserting on each outcome.
func assertSubscriptionSynced(
	t *testing.T, fake *stubLago, repo *memory.AccountRepository,
	accID, apID string,
) {
	t.Helper()
	if fake.upsertSubCalls != 1 {
		t.Errorf("UpsertSubscription calls = %d, want 1", fake.upsertSubCalls)
	}
	in := fake.lastUpsertSubArgs
	if in.ExternalCustomerID != accID {
		t.Errorf("ExternalCustomerID = %q, want %q (account.id)", in.ExternalCustomerID, accID)
	}
	if in.ExternalSubscriptionID != apID {
		t.Errorf("ExternalSubscriptionID = %q, want %q (account_plan.id)", in.ExternalSubscriptionID, apID)
	}
	if in.PlanCode != "aurora-pro" {
		t.Errorf("PlanCode = %q, want aurora-pro", in.PlanCode)
	}
	if in.TrialEndedAt.IsZero() {
		t.Error("TrialEndedAt is zero — the seeded trial window should be pinned to Lago")
	}
	if got := repo.DebugAccountPlanLagoSubscriptionID(accID); got != apID {
		t.Errorf("stored lago_subscription_id = %q, want %q (account_plan.id)", got, apID)
	}
}

// Idempotency: once the subscription id is attached, subsequent
// portal visits do not re-call Lago's UpsertSubscription (the work
// is remembered via the lago_subscription_id column).
func TestEnsureBillingPortal_RepeatCallSkipsSubscriptionUpsert(t *testing.T) {
	// Arrange
	fake := &stubLago{
		upsertCustomerID:     "lago-cust",
		upsertSubscriptionID: "lago-sub-uuid-ignored",
		portalURL:            "https://lago.test/p",
	}
	svc, _, _, _ := newSvcForSubscriptionSync(t, fake)
	if _, err := svc.EnsureBillingPortal(context.Background(), "u-portal"); err != nil {
		t.Fatalf("first call: %v", err)
	}

	// Act
	if _, err := svc.EnsureBillingPortal(context.Background(), "u-portal"); err != nil {
		t.Fatalf("second call: %v", err)
	}

	// Assert
	if fake.upsertSubCalls != 1 {
		t.Errorf("UpsertSubscription calls = %d, want 1 (idempotency miss)", fake.upsertSubCalls)
	}
}

// When the account has no active plan (signup landed but auto-
// provision skipped it), ensureLagoSubscription is a soft no-op —
// the portal still opens so the user can at least add a card.
// Belt-and-braces guard: skipping must not surface as a 5xx.
func TestEnsureBillingPortal_NoActivePlanSkipsSubscriptionUpsert(t *testing.T) {
	// Arrange — plans-port wired, but no account_plan seeded.
	repo := memory.NewAccountRepository()
	fake := &stubLago{upsertCustomerID: "lago-cust", portalURL: "https://lago.test/p"}
	svc := application.NewAccountService(repo).
		WithAudit(audit.New(&captureSink{}), "entitlements-service").
		WithPlans(repo).
		WithLago(fake)
	account(t, svc, "u-portal", "portal@example.com")

	// Act
	if _, err := svc.EnsureBillingPortal(context.Background(), "u-portal"); err != nil {
		t.Fatalf("EnsureBillingPortal: %v", err)
	}

	// Assert
	if fake.upsertSubCalls != 0 {
		t.Errorf("UpsertSubscription calls = %d, want 0 (no active plan)", fake.upsertSubCalls)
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
