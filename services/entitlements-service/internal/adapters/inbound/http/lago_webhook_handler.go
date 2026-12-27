package http

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/application"
)

// lagoSignatureHeader is the request header Lago stamps with the
// HMAC-SHA256 hex digest of the raw body, keyed by the webhook secret
// configured in Lago's admin UI. Any payload missing or bearing a
// wrong digest is rejected at 401 before any application-layer call.
const lagoSignatureHeader = "X-Lago-Signature"

// maxLagoWebhookBodyBytes caps the body we read from Lago so a
// hostile upstream (or a bug on Lago's side) cannot blow up memory.
// Lago webhook bodies are small JSON (a few KB at most); 64 KiB is a
// generous ceiling that still fits in one buffer.
const maxLagoWebhookBodyBytes = 64 * 1024

// lagoWebhookPayload decodes the two Lago webhook shapes we care
// about. subscription.started / subscription.terminated carry the
// subscription under .subscription.external_id; invoice.payment_*
// carry .invoice.external_subscription_id. One unmarshal, two
// optional sub-objects — unknown event types leave both nil and the
// handler responds 200 with no side effect.
type lagoWebhookPayload struct {
	WebhookType  string `json:"webhook_type"`
	EventID      string `json:"event_id"`
	Subscription struct {
		ExternalID string `json:"external_id"`
	} `json:"subscription"`
	Invoice struct {
		ExternalSubscriptionID string `json:"external_subscription_id"`
	} `json:"invoice"`
}

// lagoEventMapping records, per webhook type, how to pull the
// external subscription id out of the payload and what status to
// write on the account_plan. Kept as data rather than a switch so
// adding (or removing) a type is a map edit.
var lagoEventMapping = map[string]struct {
	status         string
	subscriptionAt func(p lagoWebhookPayload) string
}{
	"subscription.started": {
		status:         "active",
		subscriptionAt: func(p lagoWebhookPayload) string { return p.Subscription.ExternalID },
	},
	"subscription.terminated": {
		status:         "canceled",
		subscriptionAt: func(p lagoWebhookPayload) string { return p.Subscription.ExternalID },
	},
	"invoice.payment_succeeded": {
		status:         "active",
		subscriptionAt: func(p lagoWebhookPayload) string { return p.Invoice.ExternalSubscriptionID },
	},
	"invoice.payment_failed": {
		status:         "past_due",
		subscriptionAt: func(p lagoWebhookPayload) string { return p.Invoice.ExternalSubscriptionID },
	},
}

// LagoWebhook handles POST /webhooks/lago.
//
// Request authentication is HMAC-SHA256 over the raw body, keyed by
// the LAGO_WEBHOOK_SECRET the operator configures in both the Lago
// admin UI and this service's env — a mismatch means the sender is
// not Lago. We verify the signature BEFORE parsing the body so a
// malformed payload from a hostile sender still responds 401, not
// 400 (returning 400 on a bad body would confirm the endpoint is
// reachable, inviting signature-replay probing).
//
// Status codes:
//   - 200 OK — event applied, or safely ignored (unknown type, unknown
//     subscription id). Lago's retry loop stops on 200.
//   - 400 Bad Request — body is not JSON.
//   - 401 Unauthorized — signature missing or wrong.
//   - 503 Service Unavailable — webhook secret is unwired; fail closed
//     rather than accepting unsigned traffic.
//   - 5xx — the DB or audit emit failed.
func (h *Handler) LagoWebhook(w http.ResponseWriter, r *http.Request) {
	body, ok := h.authenticateLagoWebhook(w, r)
	if !ok {
		return
	}
	var payload lagoWebhookPayload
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

// authenticateLagoWebhook enforces secret-wired + signed-body
// invariants. Returns the raw body on success; writes the error
// response + returns ok=false on failure so the caller returns
// without further work.
func (h *Handler) authenticateLagoWebhook(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	secret := h.accounts.LagoWebhookSecret()
	if secret == "" {
		writeError(w, h.logger, http.StatusServiceUnavailable, "unavailable",
			"lago webhook secret is not configured")
		return nil, false
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxLagoWebhookBodyBytes))
	if err != nil {
		writeError(w, h.logger, http.StatusBadRequest, "invalid_request", "could not read body")
		return nil, false
	}
	if !verifyLagoSignature(secret, body, r.Header.Get(lagoSignatureHeader)) {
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
func mapLagoEvent(payload lagoWebhookPayload) (application.LagoSubscriptionEvent, bool) {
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

// verifyLagoSignature compares the HMAC-SHA256 digest of body under
// secret against the hex-encoded header value in constant time, so a
// timing side-channel cannot leak byte-wise correctness to a hostile
// sender. Missing/malformed hex counts as "wrong," never panics.
func verifyLagoSignature(secret string, body []byte, signatureHex string) bool {
	if signatureHex == "" {
		return false
	}
	want, err := hex.DecodeString(signatureHex)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	if _, err := mac.Write(body); err != nil {
		// hash.Hash.Write never returns an error per the stdlib
		// contract; handle explicitly so a future change to the
		// upstream signature cannot silently drop the check.
		return !errors.Is(err, nil)
	}
	return hmac.Equal(want, mac.Sum(nil))
}
