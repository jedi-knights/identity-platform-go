package domain_test

import (
	"testing"
	"time"

	"github.com/ocrosby/identity-platform-go/services/entitlements-service/internal/domain"
)

func TestComputeEntitlementStatus(t *testing.T) {
	// Arrange
	// Fixed instant so boundary cases evaluate deterministically.
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	future := now.Add(24 * time.Hour)
	past := now.Add(-24 * time.Hour)

	tests := []struct {
		name               string
		trialEndsAt        *time.Time
		lagoSubscriptionID string
		lagoStatus         string
		want               domain.EntitlementStatus
	}{
		{
			name:        "no trial, no subscription -> active",
			trialEndsAt: nil,
			want:        domain.EntitlementStatusActive,
		},
		{
			name:               "no trial, converted -> active",
			trialEndsAt:        nil,
			lagoSubscriptionID: "sub_abc",
			want:               domain.EntitlementStatusActive,
		},
		{
			name:        "trial in the future -> trialing",
			trialEndsAt: &future,
			want:        domain.EntitlementStatusTrialing,
		},
		{
			name:        "trial in the past, no sub -> trial_expired",
			trialEndsAt: &past,
			want:        domain.EntitlementStatusTrialExpired,
		},
		{
			name:               "trial in the past, converted -> active",
			trialEndsAt:        &past,
			lagoSubscriptionID: "sub_abc",
			want:               domain.EntitlementStatusActive,
		},
		{
			name:        "trial exactly at now (boundary) -> trial_expired",
			trialEndsAt: &now, // Before is strict; equal counts as not-before.
			want:        domain.EntitlementStatusTrialExpired,
		},
		{
			name:               "lago dunning past_due overrides active",
			trialEndsAt:        nil,
			lagoSubscriptionID: "sub_abc",
			lagoStatus:         "past_due",
			want:               domain.EntitlementStatusPastDue,
		},
		{
			name:               "lago dunning past_due overrides trialing",
			trialEndsAt:        &future,
			lagoSubscriptionID: "sub_abc",
			lagoStatus:         "past_due",
			want:               domain.EntitlementStatusPastDue,
		},
		{
			name:               "lago canceled overrides active",
			trialEndsAt:        nil,
			lagoSubscriptionID: "sub_abc",
			lagoStatus:         "canceled",
			want:               domain.EntitlementStatusTrialExpired,
		},
		{
			name:               "lago canceled wins even mid-trial",
			trialEndsAt:        &future,
			lagoSubscriptionID: "sub_abc",
			lagoStatus:         "canceled",
			want:               domain.EntitlementStatusTrialExpired,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Act
			got := domain.ComputeEntitlementStatus(tt.trialEndsAt, tt.lagoSubscriptionID, tt.lagoStatus, now)

			// Assert
			if got != tt.want {
				t.Errorf("ComputeEntitlementStatus = %q, want %q", got, tt.want)
			}
		})
	}
}
