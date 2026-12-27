package http

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jedi-knights/go-platform/audit"
	"github.com/jedi-knights/go-platform/testutil"

	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/adapters/outbound/memory"
	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/application"
	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/domain"
	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/ports"
)

// accountPlanInputWithLago shapes a minimal ActivateAccountPlanInput
// with a Lago subscription id, used across the webhook tests to seed
// a row the handler can flip.
func accountPlanInputWithLago(accountID, lagoSubID string) ports.ActivateAccountPlanInput {
	return ports.ActivateAccountPlanInput{
		AccountID:          accountID,
		PlanID:             "plan-aurora-pro",
		ValidFrom:          time.Now(),
		LagoSubscriptionID: lagoSubID,
	}
}

const testWebhookSecret = "whsec_abc_test_only"

func newLagoWebhookHandler(t *testing.T, secret string) (*Handler, *memory.AccountRepository) {
	t.Helper()
	repo := memory.NewAccountRepository()
	repo.AddPlan(domain.Plan{
		ID: "plan-aurora-pro", Code: "aurora-pro",
		DisplayName: "Aurora Pro", Tier: "paid", SeatAllowance: 1,
	})
	accSvc := application.NewAccountService(repo).
		WithAudit(audit.New(noopSink{}), "entitlements-service").
		WithPlans(repo).
		WithLagoWebhookSecret(secret)
	invSvc := application.NewInviteService(
		repo, &fakeInviteRepoForHandlerConstruction{}, &fakeEmailForHandlerConstruction{},
		application.InviteConfig{TTL: 24, SignupURLPattern: "https://example.com/{{token}}"},
	)
	return NewHandler(accSvc, invSvc, testutil.NewTestLogger()), repo
}

// seedSubscription mimics what ActivatePlan with a Lago subscription id
// would write. Done directly on the repo so these tests do not depend
// on the catalog/account plumbing — the webhook handler only cares
// about the lago_subscription_id → row linkage.
func seedSubscription(t *testing.T, repo *memory.AccountRepository, userID, lagoSubID string) string {
	t.Helper()
	acc, err := repo.UpsertPersonalAccount(context.Background(), userID, userID+"@example.com")
	if err != nil {
		t.Fatalf("seed account: %v", err)
	}
	_, _, err = repo.ActivateAccountPlan(context.Background(), accountPlanInputWithLago(acc.ID, lagoSubID))
	if err != nil {
		t.Fatalf("seed account plan: %v", err)
	}
	return acc.ID
}

// signBody produces the HMAC-SHA256 hex digest Lago sends on the
// X-Lago-Signature header. Replicated here so the test does not pull
// in the handler's signing code — verification is what we assert.
func signBody(secret, body string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(body))
	return hex.EncodeToString(mac.Sum(nil))
}

func doLagoWebhook(t *testing.T, h *Handler, body, signature string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/webhooks/lago", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	if signature != "" {
		req.Header.Set(lagoSignatureHeader, signature)
	}
	w := httptest.NewRecorder()
	h.LagoWebhook(w, req)
	return w
}

func TestLagoWebhook_InvoicePaymentSucceededFlipsToActive(t *testing.T) {
	h, repo := newLagoWebhookHandler(t, testWebhookSecret)
	accountID := seedSubscription(t, repo, "user-1", "sub-1")

	body := `{
		"webhook_type": "invoice.payment_succeeded",
		"event_id": "evt_ps_1",
		"invoice": {"external_subscription_id": "sub-1"}
	}`
	w := doLagoWebhook(t, h, body, signBody(testWebhookSecret, body))

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", w.Code, w.Body.String())
	}
	if got := repoLagoStatus(t, repo, accountID); got != "active" {
		t.Errorf("row lago_status = %q, want %q", got, "active")
	}
}

func TestLagoWebhook_InvoicePaymentFailedFlipsToPastDue(t *testing.T) {
	h, repo := newLagoWebhookHandler(t, testWebhookSecret)
	accountID := seedSubscription(t, repo, "user-1", "sub-1")

	body := `{
		"webhook_type": "invoice.payment_failed",
		"event_id": "evt_pf_1",
		"invoice": {"external_subscription_id": "sub-1"}
	}`
	w := doLagoWebhook(t, h, body, signBody(testWebhookSecret, body))

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", w.Code, w.Body.String())
	}
	if got := repoLagoStatus(t, repo, accountID); got != "past_due" {
		t.Errorf("row lago_status = %q, want %q", got, "past_due")
	}
}

func TestLagoWebhook_SubscriptionTerminatedFlipsToCanceled(t *testing.T) {
	h, repo := newLagoWebhookHandler(t, testWebhookSecret)
	accountID := seedSubscription(t, repo, "user-1", "sub-1")

	body := `{
		"webhook_type": "subscription.terminated",
		"event_id": "evt_term_1",
		"subscription": {"external_id": "sub-1"}
	}`
	w := doLagoWebhook(t, h, body, signBody(testWebhookSecret, body))

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", w.Code, w.Body.String())
	}
	if got := repoLagoStatus(t, repo, accountID); got != "canceled" {
		t.Errorf("row lago_status = %q, want %q", got, "canceled")
	}
}

func TestLagoWebhook_SubscriptionStartedFlipsToActive(t *testing.T) {
	h, repo := newLagoWebhookHandler(t, testWebhookSecret)
	accountID := seedSubscription(t, repo, "user-1", "sub-1")

	body := `{
		"webhook_type": "subscription.started",
		"event_id": "evt_start_1",
		"subscription": {"external_id": "sub-1"}
	}`
	w := doLagoWebhook(t, h, body, signBody(testWebhookSecret, body))

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", w.Code, w.Body.String())
	}
	if got := repoLagoStatus(t, repo, accountID); got != "active" {
		t.Errorf("row lago_status = %q, want %q", got, "active")
	}
}

func TestLagoWebhook_RejectsMissingSignature(t *testing.T) {
	h, repo := newLagoWebhookHandler(t, testWebhookSecret)
	accountID := seedSubscription(t, repo, "user-1", "sub-1")

	body := `{"webhook_type":"invoice.payment_succeeded","event_id":"e","invoice":{"external_subscription_id":"sub-1"}}`
	w := doLagoWebhook(t, h, body, "")

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}
	if got := repoLagoStatus(t, repo, accountID); got != "" {
		t.Errorf("row lago_status = %q, want empty (no write on unauthed)", got)
	}
}

func TestLagoWebhook_RejectsBadSignature(t *testing.T) {
	h, repo := newLagoWebhookHandler(t, testWebhookSecret)
	accountID := seedSubscription(t, repo, "user-1", "sub-1")

	body := `{"webhook_type":"invoice.payment_succeeded","event_id":"e","invoice":{"external_subscription_id":"sub-1"}}`
	w := doLagoWebhook(t, h, body, signBody("wrong-secret", body))

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}
	if got := repoLagoStatus(t, repo, accountID); got != "" {
		t.Errorf("row lago_status = %q, want empty (no write on bad sig)", got)
	}
}

func TestLagoWebhook_UnwiredSecretRespondsServiceUnavailable(t *testing.T) {
	// Empty webhook secret = operator has not configured it.
	// Fail closed — never accept an unsigned event on prod.
	h, _ := newLagoWebhookHandler(t, "")

	body := `{"webhook_type":"invoice.payment_succeeded","event_id":"e","invoice":{"external_subscription_id":"sub-1"}}`
	w := doLagoWebhook(t, h, body, signBody("anything", body))

	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503", w.Code)
	}
}

func TestLagoWebhook_UnknownSubscriptionIs200(t *testing.T) {
	h, _ := newLagoWebhookHandler(t, testWebhookSecret)
	// No subscription seeded — webhook arrives for an unknown sub.

	body := `{"webhook_type":"invoice.payment_succeeded","event_id":"e","invoice":{"external_subscription_id":"sub-unknown"}}`
	w := doLagoWebhook(t, h, body, signBody(testWebhookSecret, body))

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 (unknown sub does not loop Lago)", w.Code)
	}
}

func TestLagoWebhook_UnknownEventTypeIs200(t *testing.T) {
	h, _ := newLagoWebhookHandler(t, testWebhookSecret)

	body := `{"webhook_type":"customer.updated","event_id":"e","customer":{"external_id":"c"}}`
	w := doLagoWebhook(t, h, body, signBody(testWebhookSecret, body))

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 (ignored types do not loop Lago)", w.Code)
	}
}

func TestLagoWebhook_MalformedBodyIs400(t *testing.T) {
	h, _ := newLagoWebhookHandler(t, testWebhookSecret)

	body := `not json`
	w := doLagoWebhook(t, h, body, signBody(testWebhookSecret, body))

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", w.Code)
	}
}

// repoLagoStatus reads the first account_plan's lago_status for assertion.
// The memory repo exposes only the public port surface, so we walk its
// internal state via a helper the webhook tests own.
func repoLagoStatus(t *testing.T, repo *memory.AccountRepository, accountID string) string {
	t.Helper()
	return repo.DebugAccountPlanLagoStatus(accountID)
}
