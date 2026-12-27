package http

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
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

// testKeyPair returns a freshly-generated RSA key pair the test can
// use as a stand-in for Lago's organization keys. 2048 bits keeps
// test time negligible while matching real-world key size.
func testKeyPair(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	return priv
}

func newLagoWebhookHandler(t *testing.T, pub *rsa.PublicKey) (*Handler, *memory.AccountRepository) {
	t.Helper()
	repo := memory.NewAccountRepository()
	repo.AddPlan(domain.Plan{
		ID: "plan-aurora-pro", Code: "aurora-pro",
		DisplayName: "Aurora Pro", Tier: "paid", SeatAllowance: 1,
	})
	accSvc := application.NewAccountService(repo).
		WithAudit(audit.New(noopSink{}), "entitlements-service").
		WithPlans(repo).
		WithLagoWebhookPublicKey(pub)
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

// signBody produces the RS256 JWT Lago stamps on the
// X-Lago-Signature header. The JWT's `data` claim MUST equal the
// raw body byte-for-byte; the handler enforces this binding so a
// replay against a different body fails signature check.
func signBody(priv *rsa.PrivateKey, body string) string {
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"data": body,
		"iss":  "https://jk-lago-api.fly.dev",
	})
	signed, err := tok.SignedString(priv)
	if err != nil {
		panic(err)
	}
	return signed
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
	priv := testKeyPair(t)
	h, repo := newLagoWebhookHandler(t, &priv.PublicKey)
	accountID := seedSubscription(t, repo, "user-1", "sub-1")

	body := `{"webhook_type":"invoice.payment_succeeded","event_id":"evt_ps_1","invoice":{"external_subscription_id":"sub-1"}}`
	w := doLagoWebhook(t, h, body, signBody(priv, body))

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", w.Code, w.Body.String())
	}
	if got := repoLagoStatus(t, repo, accountID); got != "active" {
		t.Errorf("row lago_status = %q, want %q", got, "active")
	}
}

func TestLagoWebhook_InvoicePaymentFailedFlipsToPastDue(t *testing.T) {
	priv := testKeyPair(t)
	h, repo := newLagoWebhookHandler(t, &priv.PublicKey)
	accountID := seedSubscription(t, repo, "user-1", "sub-1")

	body := `{"webhook_type":"invoice.payment_failed","event_id":"evt_pf_1","invoice":{"external_subscription_id":"sub-1"}}`
	w := doLagoWebhook(t, h, body, signBody(priv, body))

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", w.Code, w.Body.String())
	}
	if got := repoLagoStatus(t, repo, accountID); got != "past_due" {
		t.Errorf("row lago_status = %q, want %q", got, "past_due")
	}
}

func TestLagoWebhook_SubscriptionTerminatedFlipsToCanceled(t *testing.T) {
	priv := testKeyPair(t)
	h, repo := newLagoWebhookHandler(t, &priv.PublicKey)
	accountID := seedSubscription(t, repo, "user-1", "sub-1")

	body := `{"webhook_type":"subscription.terminated","event_id":"evt_term_1","subscription":{"external_id":"sub-1"}}`
	w := doLagoWebhook(t, h, body, signBody(priv, body))

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", w.Code, w.Body.String())
	}
	if got := repoLagoStatus(t, repo, accountID); got != "canceled" {
		t.Errorf("row lago_status = %q, want %q", got, "canceled")
	}
}

func TestLagoWebhook_SubscriptionStartedFlipsToActive(t *testing.T) {
	priv := testKeyPair(t)
	h, repo := newLagoWebhookHandler(t, &priv.PublicKey)
	accountID := seedSubscription(t, repo, "user-1", "sub-1")

	body := `{"webhook_type":"subscription.started","event_id":"evt_start_1","subscription":{"external_id":"sub-1"}}`
	w := doLagoWebhook(t, h, body, signBody(priv, body))

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", w.Code, w.Body.String())
	}
	if got := repoLagoStatus(t, repo, accountID); got != "active" {
		t.Errorf("row lago_status = %q, want %q", got, "active")
	}
}

func TestLagoWebhook_RejectsMissingSignature(t *testing.T) {
	priv := testKeyPair(t)
	h, repo := newLagoWebhookHandler(t, &priv.PublicKey)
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

// A JWT signed with a different RSA key fails RS256 verification
// against our installed public key — exactly the shape of a payload
// forged by a party that does not hold Lago's private key.
func TestLagoWebhook_RejectsWrongKeySignature(t *testing.T) {
	priv := testKeyPair(t)
	h, repo := newLagoWebhookHandler(t, &priv.PublicKey)
	accountID := seedSubscription(t, repo, "user-1", "sub-1")

	imposter := testKeyPair(t) // not the key the handler trusts
	body := `{"webhook_type":"invoice.payment_succeeded","event_id":"e","invoice":{"external_subscription_id":"sub-1"}}`
	w := doLagoWebhook(t, h, body, signBody(imposter, body))

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}
	if got := repoLagoStatus(t, repo, accountID); got != "" {
		t.Errorf("row lago_status = %q, want empty (no write on bad sig)", got)
	}
}

// A valid RS256 signature over a DIFFERENT body than the one posted
// must still fail — the `data` claim binds the signature to the
// payload, so a replay attack that swaps the body cannot succeed
// even if the attacker captured a legitimately-signed JWT.
func TestLagoWebhook_RejectsPayloadMismatch(t *testing.T) {
	priv := testKeyPair(t)
	h, repo := newLagoWebhookHandler(t, &priv.PublicKey)
	accountID := seedSubscription(t, repo, "user-1", "sub-1")

	signedBody := `{"webhook_type":"invoice.payment_succeeded","event_id":"e","invoice":{"external_subscription_id":"sub-1"}}`
	postedBody := `{"webhook_type":"subscription.terminated","event_id":"e","subscription":{"external_id":"sub-1"}}`
	w := doLagoWebhook(t, h, postedBody, signBody(priv, signedBody))

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}
	if got := repoLagoStatus(t, repo, accountID); got != "" {
		t.Errorf("row lago_status = %q, want empty (no write on replay)", got)
	}
}

// A token that claims alg=none would be "signature-less" if the
// handler blindly honored the alg header — the classic JWT confusion
// attack. We require RS256 explicitly, so alg=none (or HS256 with
// the public key as the HMAC secret) must be rejected.
func TestLagoWebhook_RejectsAlgNone(t *testing.T) {
	priv := testKeyPair(t)
	h, _ := newLagoWebhookHandler(t, &priv.PublicKey)

	// jwt.SigningMethodNone requires the magic jwt.UnsafeAllowNoneSignatureType
	// key to produce an alg=none token — exactly the shape an attacker
	// would hand-craft.
	body := `{"webhook_type":"invoice.payment_succeeded","event_id":"e","invoice":{"external_subscription_id":"sub-1"}}`
	tok := jwt.NewWithClaims(jwt.SigningMethodNone, jwt.MapClaims{"data": body})
	signed, err := tok.SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatalf("craft alg=none token: %v", err)
	}
	w := doLagoWebhook(t, h, body, signed)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401 (alg=none must be rejected)", w.Code)
	}
}

func TestLagoWebhook_UnwiredKeyRespondsServiceUnavailable(t *testing.T) {
	// Nil public key = operator has not configured verification.
	// Fail closed — never accept an unsigned event on prod.
	h, _ := newLagoWebhookHandler(t, nil)

	body := `{"webhook_type":"invoice.payment_succeeded","event_id":"e","invoice":{"external_subscription_id":"sub-1"}}`
	w := doLagoWebhook(t, h, body, "anything")

	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503", w.Code)
	}
}

func TestLagoWebhook_UnknownSubscriptionIs200(t *testing.T) {
	priv := testKeyPair(t)
	h, _ := newLagoWebhookHandler(t, &priv.PublicKey)
	// No subscription seeded — webhook arrives for an unknown sub.

	body := `{"webhook_type":"invoice.payment_succeeded","event_id":"e","invoice":{"external_subscription_id":"sub-unknown"}}`
	w := doLagoWebhook(t, h, body, signBody(priv, body))

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 (unknown sub does not loop Lago)", w.Code)
	}
}

func TestLagoWebhook_UnknownEventTypeIs200(t *testing.T) {
	priv := testKeyPair(t)
	h, _ := newLagoWebhookHandler(t, &priv.PublicKey)

	body := `{"webhook_type":"customer.updated","event_id":"e","customer":{"external_id":"c"}}`
	w := doLagoWebhook(t, h, body, signBody(priv, body))

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 (ignored types do not loop Lago)", w.Code)
	}
}

// A mapped event whose .subscription or .invoice sub-object does
// not match the expected shape (e.g. Lago v1 variants that send an
// array, or a null, or a string where we expect an object) must
// NOT return 400 — Lago retries on 4xx/5xx. The permissive outer
// parse + per-type sub-object parse pattern ensures these land as
// 200 ignored so Lago drops the retry.
func TestLagoWebhook_MappedEventWithWrongSubObjectShapeIs200(t *testing.T) {
	priv := testKeyPair(t)
	h, _ := newLagoWebhookHandler(t, &priv.PublicKey)

	// subscription.terminated event, but .subscription is an array
	// (unexpected). Outer parse succeeds via json.RawMessage; the
	// per-type extractor fails, returns "", and the handler short-
	// circuits to 200 ignored.
	body := `{"webhook_type":"subscription.terminated","event_id":"e","subscription":[]}`
	w := doLagoWebhook(t, h, body, signBody(priv, body))

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 (wrong sub-shape must not loop Lago)", w.Code)
	}
}

func TestLagoWebhook_MalformedBodyIs400(t *testing.T) {
	priv := testKeyPair(t)
	h, _ := newLagoWebhookHandler(t, &priv.PublicKey)

	body := `not json`
	w := doLagoWebhook(t, h, body, signBody(priv, body))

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
