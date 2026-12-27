-- 000009_add_lago_status.up.sql
--
-- Adds account_plans.lago_status — the lifecycle state Lago reports
-- for the subscription via webhook events. The field is write-side
-- state that a downstream read (ComputeEntitlementStatus) consults
-- when deciding whether a subscription is active, past_due, or
-- canceled.
--
-- State model:
--   NULL        — no Lago subscription attached yet (brand-new trial;
--                 the signup auto-provision wrote account_plans but
--                 nothing has hit Lago's webhook fixtures yet).
--   'active'    — Lago reports a healthy, charged subscription.
--   'trialing'  — Lago reports we are inside the trial window. In
--                 practice we rarely read this value because the
--                 entitlements-service trial_ends_at field is the
--                 authoritative local clock; kept here for parity
--                 with Lago's own wire shape.
--   'past_due'  — Lago dunning fired (invoice.payment_failed). The
--                 workspace middleware treats this as an access gate
--                 the same way it treats trial_expired.
--   'canceled'  — the subscription was terminated. Access closes.
--
-- Nullable because every existing row predates this column; the
-- webhook receiver is the first thing that writes it. Partial index
-- on past_due + canceled so the upcoming billing-nag / revocation
-- jobs can scan only the rows that need action.

ALTER TABLE account_plans
    ADD COLUMN IF NOT EXISTS lago_status TEXT;

ALTER TABLE account_plans
    ADD CONSTRAINT account_plans_lago_status_check
        CHECK (
            lago_status IS NULL
            OR lago_status IN ('active', 'trialing', 'past_due', 'canceled')
        );

CREATE INDEX IF NOT EXISTS account_plans_lago_status_stale_idx
    ON account_plans (account_id, lago_status)
    WHERE valid_until IS NULL
      AND lago_status IN ('past_due', 'canceled');
