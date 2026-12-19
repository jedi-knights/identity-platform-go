package memory_test

import (
	"context"
	"testing"

	"github.com/jedi-knights/go-platform/apperrors"

	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/adapters/outbound/memory"
	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/domain"
)

// Shell accounts are the portal admin surface's primary artefact
// (ADR-0034 Step 1). The tests below exercise the two port methods
// that unblock cutline's backfill script and login-ui's new-tenant
// provisioning: UpsertShellAccountByStripeCustomer and
// FindByStripeCustomerID.

func TestUpsertShellAccount_CreatesOnFirstCall(t *testing.T) {
	// Arrange
	repo := memory.NewAccountRepository()

	// Act
	acc, created, err := repo.UpsertShellAccountByStripeCustomer(
		context.Background(), "cus_test_1", "Acme Corp", "ops@acme.test",
	)

	// Assert
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !created {
		t.Error("expected created=true on first call")
	}
	assertShellAccountFields(t, acc, "cus_test_1", "Acme Corp", "ops@acme.test")
}

// assertShellAccountFields pins the fields a fresh shell must carry.
// Extracted so the create test stays under the gocyclo budget while
// still asserting on every wire-shape field the HTTP handler forwards.
func assertShellAccountFields(t *testing.T, acc *domain.Account, stripeCustomerID, displayName, billingEmail string) {
	t.Helper()
	if acc.ID == "" {
		t.Error("expected non-empty ID")
	}
	if acc.StripeCustomerID != stripeCustomerID {
		t.Errorf("StripeCustomerID = %q, want %q", acc.StripeCustomerID, stripeCustomerID)
	}
	if acc.DisplayName != displayName {
		t.Errorf("DisplayName = %q, want %q", acc.DisplayName, displayName)
	}
	if acc.BillingEmail != billingEmail {
		t.Errorf("BillingEmail = %q, want %q", acc.BillingEmail, billingEmail)
	}
	if acc.IsPersonal() {
		t.Error("shell account must not report IsPersonal=true")
	}
}

func TestUpsertShellAccount_IsIdempotentOnStripeCustomerID(t *testing.T) {
	// Arrange
	repo := memory.NewAccountRepository()

	// Act — same stripe_customer_id, different display/email
	first, created1, err1 := repo.UpsertShellAccountByStripeCustomer(
		context.Background(), "cus_test_1", "First Name", "first@test",
	)
	if err1 != nil {
		t.Fatalf("first upsert failed: %v", err1)
	}
	second, created2, err2 := repo.UpsertShellAccountByStripeCustomer(
		context.Background(), "cus_test_1", "Different Name", "other@test",
	)
	if err2 != nil {
		t.Fatalf("second upsert failed: %v", err2)
	}

	// Assert — same account id, second call reports created=false.
	if first.ID != second.ID {
		t.Errorf("expected same ID across upserts, got %q and %q", first.ID, second.ID)
	}
	if !created1 {
		t.Error("expected created=true on first call")
	}
	if created2 {
		t.Error("expected created=false on idempotent replay")
	}
}

func TestUpsertShellAccount_DistinctStripeCustomersGetDistinctAccounts(t *testing.T) {
	// Arrange
	repo := memory.NewAccountRepository()

	// Act
	a, _, _ := repo.UpsertShellAccountByStripeCustomer(
		context.Background(), "cus_a", "A Corp", "a@test",
	)
	b, _, _ := repo.UpsertShellAccountByStripeCustomer(
		context.Background(), "cus_b", "B Corp", "b@test",
	)

	// Assert
	if a.ID == b.ID {
		t.Errorf("expected distinct account IDs, both got %q", a.ID)
	}
}

func TestUpsertShellAccount_RejectsEmptyStripeCustomerID(t *testing.T) {
	// Arrange
	repo := memory.NewAccountRepository()

	// Act
	_, _, err := repo.UpsertShellAccountByStripeCustomer(
		context.Background(), "", "Name", "email@test",
	)

	// Assert
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !apperrors.IsBadRequest(err) {
		t.Errorf("expected bad-request error, got %v", err)
	}
}

func TestUpsertShellAccount_RejectsEmptyDisplayName(t *testing.T) {
	// Arrange
	repo := memory.NewAccountRepository()

	// Act
	_, _, err := repo.UpsertShellAccountByStripeCustomer(
		context.Background(), "cus_1", "", "email@test",
	)

	// Assert
	if !apperrors.IsBadRequest(err) {
		t.Errorf("expected bad-request error, got %v", err)
	}
}

func TestUpsertShellAccount_RejectsEmptyBillingEmail(t *testing.T) {
	// Arrange
	repo := memory.NewAccountRepository()

	// Act
	_, _, err := repo.UpsertShellAccountByStripeCustomer(
		context.Background(), "cus_1", "Name", "",
	)

	// Assert
	if !apperrors.IsBadRequest(err) {
		t.Errorf("expected bad-request error, got %v", err)
	}
}

func TestFindByStripeCustomerID_ReturnsCreatedAccount(t *testing.T) {
	// Arrange
	repo := memory.NewAccountRepository()
	created, _, _ := repo.UpsertShellAccountByStripeCustomer(
		context.Background(), "cus_test_1", "Acme Corp", "ops@acme.test",
	)

	// Act
	found, err := repo.FindByStripeCustomerID(context.Background(), "cus_test_1")

	// Assert
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if found.ID != created.ID {
		t.Errorf("Find returned ID %q, want %q (just-created)", found.ID, created.ID)
	}
}

func TestFindByStripeCustomerID_NotFoundIsErrCodeNotFound(t *testing.T) {
	// Arrange
	repo := memory.NewAccountRepository()

	// Act
	_, err := repo.FindByStripeCustomerID(context.Background(), "cus_does_not_exist")

	// Assert
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !apperrors.IsNotFound(err) {
		t.Errorf("expected not-found error, got %v", err)
	}
}

func TestFindByStripeCustomerID_RejectsEmptyID(t *testing.T) {
	// Arrange
	repo := memory.NewAccountRepository()

	// Act
	_, err := repo.FindByStripeCustomerID(context.Background(), "")

	// Assert
	if !apperrors.IsBadRequest(err) {
		t.Errorf("expected bad-request error, got %v", err)
	}
}

// TestShellAndPersonal_AreDisjoint verifies that a personal account
// does not leak into FindByStripeCustomerID, and a shell account does
// not leak into FindByUserID. Load-bearing for the portal onramp:
// the two lookup paths index on distinct columns and must not
// cross-return.
func TestShellAndPersonal_AreDisjoint(t *testing.T) {
	// Arrange
	repo := memory.NewAccountRepository()
	_, _ = repo.UpsertPersonalAccount(context.Background(), "user-1", "u1@test")
	_, _, _ = repo.UpsertShellAccountByStripeCustomer(
		context.Background(), "cus_1", "Shell", "shell@test",
	)

	// Act + Assert — the personal account is not returned via Stripe lookup.
	if _, err := repo.FindByStripeCustomerID(context.Background(), "user-1"); !apperrors.IsNotFound(err) {
		t.Errorf("personal account leaked into FindByStripeCustomerID: %v", err)
	}
	// And the shell account is not returned via user lookup.
	if _, err := repo.FindByUserID(context.Background(), "cus_1"); !apperrors.IsNotFound(err) {
		t.Errorf("shell account leaked into FindByUserID: %v", err)
	}
}
