package application_test

import (
	"context"
	"testing"

	"github.com/jedi-knights/go-platform/apperrors"

	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/application"
)

// Shell-account tests exercise the admin surface introduced by ADR-0033
// / ADR-0034: CreateShellAccount is idempotent on stripe_customer_id,
// emits account_shell_created only on the insert path, and
// GetAccountByStripeCustomer surfaces not-found distinctly.

func TestCreateShellAccount_Returns201ShapeOnCreate(t *testing.T) {
	// Arrange
	svc, sink := newSvc()

	// Act
	acc, created, err := svc.CreateShellAccount(context.Background(), application.CreateShellAccountRequest{
		StripeCustomerID: "cus_1",
		DisplayName:      "Acme",
		BillingEmail:     "ops@acme.test",
	})

	// Assert
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !created {
		t.Error("expected created=true on first call")
	}
	if acc.ID == "" {
		t.Error("expected non-empty account id")
	}
	if len(sink.events) != 1 {
		t.Fatalf("expected 1 audit event, got %d", len(sink.events))
	}
	if sink.events[0].EventType != "account_shell_created" {
		t.Errorf("EventType = %q, want account_shell_created", sink.events[0].EventType)
	}
}

func TestCreateShellAccount_IdempotentReplaySuppressesAudit(t *testing.T) {
	// Arrange
	svc, sink := newSvc()

	// Act — first call creates, second call must be a no-op for audit.
	_, _, _ = svc.CreateShellAccount(context.Background(), application.CreateShellAccountRequest{
		StripeCustomerID: "cus_1",
		DisplayName:      "Acme",
		BillingEmail:     "ops@acme.test",
	})
	_, created, err := svc.CreateShellAccount(context.Background(), application.CreateShellAccountRequest{
		StripeCustomerID: "cus_1",
		DisplayName:      "Acme",
		BillingEmail:     "ops@acme.test",
	})

	// Assert
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if created {
		t.Error("expected created=false on idempotent replay")
	}
	// Only the first call should have emitted an audit event.
	if len(sink.events) != 1 {
		t.Errorf("expected exactly 1 audit event across both calls, got %d", len(sink.events))
	}
}

func TestCreateShellAccount_RejectsEmptyStripeCustomerID(t *testing.T) {
	// Arrange
	svc, _ := newSvc()

	// Act
	_, _, err := svc.CreateShellAccount(context.Background(), application.CreateShellAccountRequest{
		StripeCustomerID: "",
		DisplayName:      "Acme",
		BillingEmail:     "ops@acme.test",
	})

	// Assert
	if !apperrors.IsBadRequest(err) {
		t.Errorf("expected bad-request error, got %v", err)
	}
}

func TestGetAccountByStripeCustomer_ReturnsCreatedShell(t *testing.T) {
	// Arrange
	svc, _ := newSvc()
	created, _, _ := svc.CreateShellAccount(context.Background(), application.CreateShellAccountRequest{
		StripeCustomerID: "cus_1",
		DisplayName:      "Acme",
		BillingEmail:     "ops@acme.test",
	})

	// Act
	found, err := svc.GetAccountByStripeCustomer(context.Background(), "cus_1")

	// Assert
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if found.ID != created.ID {
		t.Errorf("Get returned ID %q, want just-created %q", found.ID, created.ID)
	}
}

func TestGetAccountByStripeCustomer_NotFoundSurfacesCleanly(t *testing.T) {
	// Arrange
	svc, _ := newSvc()

	// Act
	_, err := svc.GetAccountByStripeCustomer(context.Background(), "cus_does_not_exist")

	// Assert — cutline's backfill script branches on IsNotFound to decide
	// whether to create a new shell; make sure the error code round-trips.
	if !apperrors.IsNotFound(err) {
		t.Errorf("expected not-found error, got %v", err)
	}
}

func TestGetAccountByStripeCustomer_RejectsEmptyID(t *testing.T) {
	// Arrange
	svc, _ := newSvc()

	// Act
	_, err := svc.GetAccountByStripeCustomer(context.Background(), "")

	// Assert
	if !apperrors.IsBadRequest(err) {
		t.Errorf("expected bad-request error, got %v", err)
	}
}
