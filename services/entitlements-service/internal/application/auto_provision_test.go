package application_test

import (
	"context"
	"testing"

	"github.com/jedi-knights/go-platform/audit"

	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/adapters/outbound/memory"
	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/application"
	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/domain"
)

// newSvcWithAutoProvPlan wires a service with a single auto-
// provision-flagged plan seeded in the catalog, so the test does not
// have to repeat the setup boilerplate.
func newSvcWithAutoProvPlan(planCode string) (*application.AccountService, *memory.AccountRepository) {
	repo := memory.NewAccountRepository()
	repo.AddPlan(domain.Plan{
		ID: "plan-" + planCode, Code: planCode,
		DisplayName: planCode, Tier: "addon", SeatAllowance: 1,
		TrialDays: 7, AutoProvisionOnSignup: true,
	})
	svc := application.NewAccountService(repo).
		WithAudit(audit.New(&captureSink{}), "entitlements-service").
		WithPlans(repo)
	return svc, repo
}

func TestAutoProvisionDefaultPlans_ActivatesFlaggedPlan(t *testing.T) {
	// Arrange
	svc, _ := newSvcWithAutoProvPlan("aurora-pro")
	accID := account(t, svc, "u-provision", "prov@example.com")

	// Act
	res, err := svc.AutoProvisionDefaultPlans(context.Background(), "u-provision")

	// Assert
	if err != nil {
		t.Fatalf("AutoProvisionDefaultPlans: %v", err)
	}
	if res.AccountID != accID {
		t.Errorf("AccountID = %q, want %q", res.AccountID, accID)
	}
	if len(res.Activated) != 1 || res.Activated[0] != "aurora-pro" {
		t.Errorf("Activated = %v, want [aurora-pro]", res.Activated)
	}
	if len(res.Skipped) != 0 {
		t.Errorf("Skipped = %v, want []", res.Skipped)
	}
}

func TestAutoProvisionDefaultPlans_IsIdempotent(t *testing.T) {
	// Arrange
	svc, _ := newSvcWithAutoProvPlan("aurora-pro")
	_ = account(t, svc, "u-provision", "prov@example.com")

	// Act: run twice
	if _, err := svc.AutoProvisionDefaultPlans(context.Background(), "u-provision"); err != nil {
		t.Fatalf("first call: %v", err)
	}
	res, err := svc.AutoProvisionDefaultPlans(context.Background(), "u-provision")

	// Assert: second call returns the plan in Skipped, not Activated.
	if err != nil {
		t.Fatalf("second call: %v", err)
	}
	if len(res.Activated) != 0 {
		t.Errorf("Activated = %v, want [] on replay", res.Activated)
	}
	if len(res.Skipped) != 1 || res.Skipped[0] != "aurora-pro" {
		t.Errorf("Skipped = %v, want [aurora-pro]", res.Skipped)
	}
}

func TestAutoProvisionDefaultPlans_NoFlaggedPlansIsNoOp(t *testing.T) {
	// Arrange: plan exists but the auto-provision flag is OFF.
	repo := memory.NewAccountRepository()
	repo.AddPlan(domain.Plan{
		ID: "plan-touchline-free", Code: "touchline-free",
		DisplayName: "Touchline Free", Tier: "free", SeatAllowance: 1,
		AutoProvisionOnSignup: false,
	})
	svc := application.NewAccountService(repo).
		WithAudit(audit.New(&captureSink{}), "entitlements-service").
		WithPlans(repo)
	_ = account(t, svc, "u-provision", "prov@example.com")

	// Act
	res, err := svc.AutoProvisionDefaultPlans(context.Background(), "u-provision")

	// Assert
	if err != nil {
		t.Fatalf("AutoProvisionDefaultPlans: %v", err)
	}
	if len(res.Activated) != 0 || len(res.Skipped) != 0 {
		t.Errorf("want empty result, got Activated=%v Skipped=%v", res.Activated, res.Skipped)
	}
}

func TestAutoProvisionDefaultPlans_MissingAccountSurfaces(t *testing.T) {
	// Arrange: catalog has an auto-provision plan but the user has no
	// personal account yet — that's a bug in the caller (signup should
	// create the account first), so the service surfaces it.
	svc, _ := newSvcWithAutoProvPlan("aurora-pro")

	// Act
	_, err := svc.AutoProvisionDefaultPlans(context.Background(), "u-never-registered")

	// Assert
	if err == nil {
		t.Fatal("expected error when personal account is missing")
	}
}

func TestAutoProvisionDefaultPlans_EmptyUserIDRejected(t *testing.T) {
	// Arrange
	svc, _ := newSvcWithAutoProvPlan("aurora-pro")

	// Act
	_, err := svc.AutoProvisionDefaultPlans(context.Background(), "")

	// Assert
	if err == nil {
		t.Fatal("expected error on empty user_id")
	}
}
