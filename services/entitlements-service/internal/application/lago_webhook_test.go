package application_test

import (
	"context"
	"testing"

	"github.com/jedi-knights/go-platform/apperrors"

	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/adapters/outbound/memory"
	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/application"
)

// seedActivePlanWithLagoSub seeds a personal account, activates the
// seeded plan on it, and stamps in a lago_subscription_id so the
// webhook-receive path has a real row to flip. Returns the account
// id and the account_plans row id used as Lago's external_id.
func seedActivePlanWithLagoSub(t *testing.T, planCode, lagoSubID string) (*application.AccountService, *memory.AccountRepository, *captureSink, string, string) {
	t.Helper()
	svc, repo, sink := newSvcWithPlan(planCode)
	accountID := account(t, svc, "webhook-user", "wh@example.com")
	res, err := svc.ActivatePlan(context.Background(), application.ActivatePlanRequest{
		AccountID:          accountID,
		PlanCode:           planCode,
		LagoSubscriptionID: lagoSubID,
	})
	if err != nil {
		t.Fatalf("seed ActivatePlan: %v", err)
	}
	// Drain any audit events emitted during seeding so the test
	// asserts only on events the use case under test produced.
	sink.events = nil
	return svc, repo, sink, accountID, res.Plan.ID
}

func TestApplyLagoSubscriptionEvent_FlipsStatusAndEmitsAudit(t *testing.T) {
	svc, _, sink, accountID, _ := seedActivePlanWithLagoSub(t, "aurora-pro", "ap_sub_1")

	out, err := svc.ApplyLagoSubscriptionEvent(context.Background(), application.LagoSubscriptionEvent{
		EventID:                "evt_1",
		ExternalSubscriptionID: "ap_sub_1",
		NewLagoStatus:          "past_due",
	})
	if err != nil {
		t.Fatalf("ApplyLagoSubscriptionEvent: %v", err)
	}
	if !out.Found {
		t.Errorf("Found = false, want true for a matching subscription")
	}
	if out.AccountID != accountID {
		t.Errorf("AccountID = %q, want %q", out.AccountID, accountID)
	}
	if !containsEvent(sink.events, "lago_subscription_event_applied") {
		t.Errorf("expected lago_subscription_event_applied event, got %v", eventTypes(sink.events))
	}
}

func TestApplyLagoSubscriptionEvent_UnknownSubscriptionReturnsFoundFalse(t *testing.T) {
	svc, _, sink, _, _ := seedActivePlanWithLagoSub(t, "aurora-pro", "ap_sub_1")

	out, err := svc.ApplyLagoSubscriptionEvent(context.Background(), application.LagoSubscriptionEvent{
		EventID:                "evt_2",
		ExternalSubscriptionID: "ap_sub_unknown",
		NewLagoStatus:          "canceled",
	})
	if err != nil {
		t.Fatalf("ApplyLagoSubscriptionEvent: %v", err)
	}
	if out.Found {
		t.Errorf("Found = true, want false for an unknown subscription")
	}
	if containsEvent(sink.events, "lago_subscription_event_applied") {
		t.Errorf("expected no audit event when subscription not found, got %v", eventTypes(sink.events))
	}
}

// Lago's webhook envelope does not put a dedicated event id at the
// top level — the per-object lago_id carries identity instead. The
// application layer must accept an empty EventID so a real webhook
// is not rejected as bad-request; the HTTP handler then lands on
// 200, not 400, and Lago drops its retry loop.
func TestApplyLagoSubscriptionEvent_EmptyEventIDIsAccepted(t *testing.T) {
	svc, _, _, _, _ := seedActivePlanWithLagoSub(t, "aurora-pro", "ap_sub_1")

	out, err := svc.ApplyLagoSubscriptionEvent(context.Background(), application.LagoSubscriptionEvent{
		ExternalSubscriptionID: "ap_sub_1",
		NewLagoStatus:          "past_due",
	})
	if err != nil {
		t.Fatalf("ApplyLagoSubscriptionEvent with empty EventID: %v", err)
	}
	if !out.Found {
		t.Errorf("Found = false, want true for a matching subscription")
	}
}

func TestApplyLagoSubscriptionEvent_RejectsEmptyFields(t *testing.T) {
	svc, _, _, _, _ := seedActivePlanWithLagoSub(t, "aurora-pro", "ap_sub_1")

	cases := []struct {
		name  string
		event application.LagoSubscriptionEvent
	}{
		{"missing external subscription id", application.LagoSubscriptionEvent{EventID: "evt", NewLagoStatus: "active"}},
		{"missing status", application.LagoSubscriptionEvent{EventID: "evt", ExternalSubscriptionID: "ap_sub_1"}},
		{"unknown status", application.LagoSubscriptionEvent{EventID: "evt", ExternalSubscriptionID: "ap_sub_1", NewLagoStatus: "frobnicated"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := svc.ApplyLagoSubscriptionEvent(context.Background(), c.event)
			if err == nil {
				t.Fatal("expected bad-request error, got nil")
			}
			if !apperrors.IsBadRequest(err) {
				t.Errorf("err = %v, want BadRequest", err)
			}
		})
	}
}

// Replaying the same event should remain a no-op at the row level
// (same status written) and still emit one audit entry per call —
// at this layer we do not deduplicate event ids; that belongs to the
// HTTP adapter's idempotency log (follow-up). The use case must stay
// safely re-invokable so Lago's retry policy does not corrupt state.
func TestApplyLagoSubscriptionEvent_IdempotentRewriteIsSafe(t *testing.T) {
	svc, _, _, _, _ := seedActivePlanWithLagoSub(t, "aurora-pro", "ap_sub_1")

	for i := 0; i < 3; i++ {
		out, err := svc.ApplyLagoSubscriptionEvent(context.Background(), application.LagoSubscriptionEvent{
			EventID:                "evt_replay",
			ExternalSubscriptionID: "ap_sub_1",
			NewLagoStatus:          "past_due",
		})
		if err != nil {
			t.Fatalf("iteration %d: %v", i, err)
		}
		if !out.Found {
			t.Fatalf("iteration %d: Found = false", i)
		}
	}
}
