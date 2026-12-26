-- 000007_add_auto_provision_on_signup.up.sql
--
-- Add plans.auto_provision_on_signup — flags catalog rows that should
-- be activated automatically for a new user's personal account at
-- signup time. The signup hook in identity-service calls the new
-- POST /users/{user_id}/auto-provision endpoint, which enumerates
-- every plan with the flag set and calls ActivatePlan for each.
--
-- Default FALSE preserves every existing plan's non-provisioning
-- shape (touchline-free / coach / club etc.) — only Aurora Pro flips
-- to TRUE via the accompanying seed update, so touchline users do not
-- start getting Aurora subscriptions attached at signup.

ALTER TABLE plans
    ADD COLUMN IF NOT EXISTS auto_provision_on_signup BOOLEAN NOT NULL DEFAULT FALSE;

-- Partial index so the "which plans auto-provision?" catalog scan the
-- signup hook runs is a bitmap on the TRUE rows (today: one row —
-- aurora-pro). The partial condition keeps the index tiny and
-- maintenance-free as the catalog grows.
CREATE INDEX IF NOT EXISTS plans_auto_provision_idx
    ON plans (code)
    WHERE auto_provision_on_signup;
