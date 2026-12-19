package http_test

import (
	"encoding/json"
	stdhttp "net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/adapters/inbound/http"
)

// Admin-surface handler tests pin the wire shape the portal admin
// endpoints introduced by ADR-0034 Step 1 commit to. Shared helpers
// (newHandler, postJSON, testLogger) live in handler_test.go.

func TestAdminCreateAccount_Returns201WithAccountID(t *testing.T) {
	// Arrange
	handler := newHandler()

	// Act
	w := postJSON(t, handler, "/admin/accounts",
		`{"stripe_customer_id":"cus_test_1","display_name":"Acme","billing_email":"ops@acme.test"}`)

	// Assert
	if w.Code != stdhttp.StatusCreated {
		t.Fatalf("status = %d, want 201; body: %s", w.Code, w.Body.String())
	}
	resp := decodeAdminAccountResponse(t, w)
	if resp.AccountID == "" {
		t.Error("expected non-empty account_id")
	}
	if resp.StripeCustomerID != "cus_test_1" {
		t.Errorf("stripe_customer_id = %q, want cus_test_1", resp.StripeCustomerID)
	}
	if !resp.Created {
		t.Error("expected created=true on first call")
	}
}

func TestAdminCreateAccount_IdempotentReturns200OnRepeat(t *testing.T) {
	// Arrange
	handler := newHandler()
	first := postJSON(t, handler, "/admin/accounts",
		`{"stripe_customer_id":"cus_test_1","display_name":"Acme","billing_email":"ops@acme.test"}`)
	firstResp := decodeAdminAccountResponse(t, first)

	// Act — same stripe_customer_id, different display/email.
	w := postJSON(t, handler, "/admin/accounts",
		`{"stripe_customer_id":"cus_test_1","display_name":"Second","billing_email":"other@test"}`)

	// Assert
	if w.Code != stdhttp.StatusOK {
		t.Fatalf("status = %d, want 200 on idempotent replay; body: %s", w.Code, w.Body.String())
	}
	resp := decodeAdminAccountResponse(t, w)
	if resp.AccountID != firstResp.AccountID {
		t.Errorf("account_id = %q, want same as first (%q)", resp.AccountID, firstResp.AccountID)
	}
	if resp.Created {
		t.Error("expected created=false on idempotent replay")
	}
}

func TestAdminCreateAccount_400OnMalformedBody(t *testing.T) {
	// Arrange
	handler := newHandler()

	// Act — missing stripe_customer_id.
	w := postJSON(t, handler, "/admin/accounts",
		`{"display_name":"Acme","billing_email":"ops@acme.test"}`)

	// Assert
	if w.Code != stdhttp.StatusBadRequest {
		t.Errorf("status = %d, want 400; body: %s", w.Code, w.Body.String())
	}
}

func TestAdminCreateAccount_400OnUnparseableJSON(t *testing.T) {
	// Arrange
	handler := newHandler()

	// Act
	w := postJSON(t, handler, "/admin/accounts", `{not-json`)

	// Assert
	if w.Code != stdhttp.StatusBadRequest {
		t.Errorf("status = %d, want 400; body: %s", w.Code, w.Body.String())
	}
}

func TestGetAccountByStripeCustomer_Returns200ForExistingAccount(t *testing.T) {
	// Arrange
	handler := newHandler()
	created := postJSON(t, handler, "/admin/accounts",
		`{"stripe_customer_id":"cus_lookup","display_name":"Acme","billing_email":"ops@acme.test"}`)
	createdResp := decodeAdminAccountResponse(t, created)

	// Act
	w := getPath(t, handler, "/accounts/by-stripe-customer/cus_lookup")

	// Assert
	if w.Code != stdhttp.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", w.Code, w.Body.String())
	}
	resp := decodeAdminAccountResponse(t, w)
	if resp.AccountID != createdResp.AccountID {
		t.Errorf("account_id = %q, want just-created %q", resp.AccountID, createdResp.AccountID)
	}
	if resp.Created {
		t.Error("read path must report created=false")
	}
}

func TestGetAccountByStripeCustomer_Returns404ForMissingAccount(t *testing.T) {
	// Arrange
	handler := newHandler()

	// Act
	w := getPath(t, handler, "/accounts/by-stripe-customer/cus_missing")

	// Assert — cutline's backfill script branches on 404; the wire
	// contract matters here.
	if w.Code != stdhttp.StatusNotFound {
		t.Errorf("status = %d, want 404; body: %s", w.Code, w.Body.String())
	}
}

// --- helpers --------------------------------------------------------

type adminAccountResponse struct {
	AccountID        string `json:"account_id"`
	StripeCustomerID string `json:"stripe_customer_id"`
	LagoCustomerID   string `json:"lago_customer_id"`
	BillingEmail     string `json:"billing_email"`
	DisplayName      string `json:"display_name"`
	Created          bool   `json:"created"`
}

func decodeAdminAccountResponse(t *testing.T, w *httptest.ResponseRecorder) adminAccountResponse {
	t.Helper()
	var resp adminAccountResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response: %v; body: %s", err, w.Body.String())
	}
	return resp
}

func getPath(t *testing.T, handler *http.Handler, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(stdhttp.MethodGet, path, strings.NewReader(""))
	w := httptest.NewRecorder()
	http.NewRouter(handler, testLogger()).ServeHTTP(w, req)
	return w
}
