-- 000006_add_trial_support.up.sql
--
-- Adds plan-level trial duration and account-plan trial expiry to the
-- entitlements catalog. Composes with ADR-0028 (hybrid check location,
-- plan.code matches Lago plan.code) and ADR-0019 (Lago/Stripe billing):
--
--   plans.trial_days      - how long the plan's trial lasts. 0 = no
--                           trial (free plans, add-ons that bill on
--                           first use). Non-negative; interpreted as
--                           whole days.
--   account_plans
--     .trial_ends_at      - absolute timestamp the trial converts into
--                           a billable subscription. NULL means the
--                           plan has no trial, or the plan did but the
--                           trial window has already been "consumed"
--                           (migration/reconciliation path).
--
-- Why absolute trial_ends_at on the row (not computed on read):
--   * Plan trial_days can change in the catalog (ops decision, A/B
--     experiment). A user who signed up under trial_days=7 keeps that
--     7-day trial even if the catalog later flips to 14. Storing the
--     resolved end timestamp pins per-row intent at activation time.
--   * Queries for "who is still trialing, who's about to expire?" are
--     cheap and index-friendly on an absolute timestamp.
--
-- Nullability: trial_ends_at is NULL when plan.trial_days = 0 at
-- activation. ActivatePlan sets it when > 0. Existing rows (pre-
-- migration) get NULL — none of them had a trial, so the semantic
-- is correct.
--
-- Check constraint: trial_ends_at must be strictly after valid_from
-- (a zero-length trial is meaningless; non-trial rows stay NULL).
-- Mirrors the existing account_plans_valid_range check pattern.

ALTER TABLE plans
    ADD COLUMN IF NOT EXISTS trial_days INTEGER NOT NULL DEFAULT 0
        CHECK (trial_days >= 0);

ALTER TABLE account_plans
    ADD COLUMN IF NOT EXISTS trial_ends_at TIMESTAMPTZ;

ALTER TABLE account_plans
    ADD CONSTRAINT account_plans_trial_ends_at_after_valid_from
        CHECK (trial_ends_at IS NULL OR trial_ends_at > valid_from);

-- Partial index for the "currently trialing, expiring soon" query the
-- auth-server claim enrichment and the billing-nag job both need.
-- Rows where valid_until IS NOT NULL (plan closed) are excluded so
-- the index stays hot on only live subscriptions.
CREATE INDEX IF NOT EXISTS account_plans_trialing_idx
    ON account_plans (account_id, trial_ends_at)
    WHERE valid_until IS NULL AND trial_ends_at IS NOT NULL;
