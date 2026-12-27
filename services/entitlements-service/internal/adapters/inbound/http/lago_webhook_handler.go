package http

import (
	"crypto/rsa"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/golang-jwt/jwt/v5"

	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/application"
)

// lagoSignatureHeader is the request header Lago stamps with the
// RS256 JWT it signs each webhook with. The JWT's `data` claim
// carries the raw JSON payload as a string; verification succeeds
// only when the RS256 signature checks out against Lago's public
// key AND `data` matches the request body byte-for-byte.
const lagoSignatureHeader = "X-Lago-Signature"

// maxLagoWebhookBodyBytes caps the body we read from Lago so a
// hostile upstream (or a bug on Lago's side) cannot blow up memory.
// Lago webhook bodies are small JSON (a few KB at most); 64 KiB is a
// generous ceiling that still fits in one buffer.
const maxLagoWebhookBodyBytes = 64 * 1024

// lagoWebhookEnvelope is the outer shape we can count on across
// every Lago webhook type. The sub-object fields live in
// [lagoSubscriptionBody] / [lagoInvoiceBody] which are only parsed
// when webhook_type routes to a handler that needs them. We keep
// Subscription / Invoice as json.RawMessage here so the outer parse
// never fails on an unrelated event whose "subscription" or
// "invoice" field is an array, a plain string, or absent — Lago
// fires a mix of events we ignore, and we want "ignored" to be
// 200 OK, not 400.
type lagoWebhookEnvelope struct {
	WebhookType  string          `json:"webhook_type"`
	EventID      string          `json:"event_id"`
	Subscription json.RawMessage `json:"subscription"`
	Invoice      json.RawMessage `json:"invoice"`
}

// lagoSubscriptionBody decodes the shape we need from
// subscription.* events. external_id is the value we stamped at
// create time (account_plans.id) and the key the UPDATE uses.
type lagoSubscriptionBody struct {
	ExternalID string `json:"external_id"`
}

// lagoInvoiceBody decodes the shape we need from invoice.* events.
// external_subscription_id is the Lago-held mirror of
// subscription.external_id — same value, different envelope.
type lagoInvoiceBody struct {
	ExternalSubscriptionID string `json:"external_subscription_id"`
}

// lagoEventMapping records, per webhook type, how to pull the
// external subscription id out of the envelope and what status to
// write on the account_plan. subscriptionAt returns "" when the
// sub-object fails to parse into the expected shape; callers treat
// that case the same as an unknown-type event (200 ignored) so an
// unexpected payload shape from Lago never loops its retry.
var lagoEventMapping = map[string]struct {
	status         string
	subscriptionAt func(e lagoWebhookEnvelope) string
}{
	"subscription.started": {
		status:         "active",
		subscriptionAt: extractSubscriptionExternalID,
	},
	"subscription.terminated": {
		status:         "canceled",
		subscriptionAt: extractSubscriptionExternalID,
	},
	"invoice.payment_succeeded": {
		status:         "active",
		subscriptionAt: extractInvoiceExternalSubscriptionID,
	},
	"invoice.payment_failed": {
		status:         "past_due",
		subscriptionAt: extractInvoiceExternalSubscriptionID,
	},
}

// extractSubscriptionExternalID decodes the .subscription sub-object
// in the envelope and returns its external_id. Returns "" when the
// sub-object is missing or shape-mismatched — see lagoEventMapping.
func extractSubscriptionExternalID(e lagoWebhookEnvelope) string {
	if len(e.Subscription) == 0 {
		return ""
	}
	var sub lagoSubscriptionBody
	if err := json.Unmarshal(e.Subscription, &sub); err != nil {
		return ""
	}
	return sub.ExternalID
}

// extractInvoiceExternalSubscriptionID decodes the .invoice sub-
// object and returns its external_subscription_id. Same "" semantics
// as extractSubscriptionExternalID.
func extractInvoiceExternalSubscriptionID(e lagoWebhookEnvelope) string {
	if len(e.Invoice) == 0 {
		return ""
	}
	var inv lagoInvoiceBody
	if err := json.Unmarshal(e.Invoice, &inv); err != nil {
		return ""
	}
	return inv.ExternalSubscriptionID
}

// LagoWebhook handles POST /webhooks/lago.
//
// Request authentication is an RS256 JWT in the X-Lago-Signature
// header. Lago signs each webhook with its organization-scoped
// private key; this service verifies with the matching public key
// fetched at startup from /api/v1/webhooks/public_key on Lago. The
// JWT's `data` claim MUST equal the raw body as a string — this
// binds the signature to the payload, so a replay against a
// different body fails. We verify BEFORE parsing the body so a
// malformed payload from a hostile sender responds 401, not 400.
//
// Status codes:
//   - 200 OK — event applied, or safely ignored (unknown type,
//     unknown subscription id). Lago's retry loop stops on 200.
//   - 400 Bad Request — body is not JSON.
//   - 401 Unauthorized — signature missing, malformed, or wrong.
//   - 503 Service Unavailable — Lago public key is unwired; fail
//     closed rather than accepting unsigned traffic.
//   - 5xx — the DB or audit emit failed.
func (h *Handler) LagoWebhook(w http.ResponseWriter, r *http.Request) {
	body, ok := h.authenticateLagoWebhook(w, r)
	if !ok {
		return
	}
	var payload lagoWebhookEnvelope
	if err := json.Unmarshal(body, &payload); err != nil {
		writeError(w, h.logger, http.StatusBadRequest, "invalid_request", "malformed JSON body")
		return
	}
	evt, ignore := mapLagoEvent(payload)
	if ignore {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ignored"})
		return
	}
	res, err := h.accounts.ApplyLagoSubscriptionEvent(r.Context(), evt)
	if err != nil {
		writeAppError(w, h.logger, err)
		return
	}
	if !res.Found {
		// Lago has a subscription for an account the local DB has not
		// activated — common during backfills. Respond 200 so Lago
		// drops the retry; an operator can reconcile out-of-band.
		writeJSON(w, http.StatusOK, map[string]string{"status": "unknown_subscription"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "applied"})
}

// authenticateLagoWebhook enforces key-wired + signed-body
// invariants. Returns the raw body on success; writes the error
// response + returns ok=false on failure so the caller returns
// without further work.
func (h *Handler) authenticateLagoWebhook(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	pub := h.accounts.LagoWebhookPublicKey()
	if pub == nil {
		writeError(w, h.logger, http.StatusServiceUnavailable, "unavailable",
			"lago webhook verification key is not configured")
		return nil, false
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxLagoWebhookBodyBytes))
	if err != nil {
		writeError(w, h.logger, http.StatusBadRequest, "invalid_request", "could not read body")
		return nil, false
	}
	if !verifyLagoJWT(pub, body, r.Header.Get(lagoSignatureHeader)) {
		writeError(w, h.logger, http.StatusUnauthorized, "unauthorized",
			"invalid or missing "+lagoSignatureHeader)
		return nil, false
	}
	return body, true
}

// mapLagoEvent turns a parsed payload into the application-layer
// event shape. Returns ignore=true for unknown types or empty
// subscription-id fields so the handler responds 200 without a DB
// write.
func mapLagoEvent(payload lagoWebhookEnvelope) (application.LagoSubscriptionEvent, bool) {
	mapping, ok := lagoEventMapping[payload.WebhookType]
	if !ok {
		return application.LagoSubscriptionEvent{}, true
	}
	externalSubscriptionID := mapping.subscriptionAt(payload)
	if externalSubscriptionID == "" {
		return application.LagoSubscriptionEvent{}, true
	}
	return application.LagoSubscriptionEvent{
		EventID:                payload.EventID,
		ExternalSubscriptionID: externalSubscriptionID,
		NewLagoStatus:          mapping.status,
	}, false
}

// verifyLagoJWT decodes signatureJWT as an RS256 JWT, verifies the
// signature against pub, and asserts the embedded `data` claim
// matches body byte-for-byte via constant-time compare. Missing,
// malformed, wrong-algorithm, wrong-key, or payload-mismatch all
// return false; nothing panics.
//
// We require alg=RS256 explicitly — a lax implementation that
// accepts whatever `alg` the token claims lets an attacker swap to
// `none` or to an HMAC with the public key as the shared secret
// (the classic JWT confusion attack).
func verifyLagoJWT(pub *rsa.PublicKey, body []byte, signatureJWT string) bool {
	if signatureJWT == "" {
		return false
	}
	claims, ok := parseLagoJWT(pub, signatureJWT)
	if !ok {
		return false
	}
	data, ok := claims["data"].(string)
	if !ok {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(data), body) == 1
}

// parseLagoJWT runs the RS256 signature check and returns the
// claims. Split from verifyLagoJWT so the signature + payload-match
// logic each stays inside the gocyclo budget.
func parseLagoJWT(pub *rsa.PublicKey, signatureJWT string) (jwt.MapClaims, bool) {
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithoutClaimsValidation(),
	)
	token, err := parser.ParseWithClaims(signatureJWT, jwt.MapClaims{}, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, errors.New("unexpected signing method")
		}
		return pub, nil
	})
	if err != nil || token == nil || !token.Valid {
		return nil, false
	}
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, false
	}
	return claims, true
}
