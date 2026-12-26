-- 000006_add_trial_support.down.sql
--
-- Reverse of 000006_add_trial_support.up.sql. Dropping these
-- columns is lossy — any trial state the application wrote is gone
-- after a successful down — so operators should only run this in
-- dev/CI environments.

DROP INDEX IF EXISTS account_plans_trialing_idx;

ALTER TABLE account_plans
    DROP CONSTRAINT IF EXISTS account_plans_trial_ends_at_after_valid_from;

ALTER TABLE account_plans
    DROP COLUMN IF EXISTS trial_ends_at;

ALTER TABLE plans
    DROP COLUMN IF EXISTS trial_days;
