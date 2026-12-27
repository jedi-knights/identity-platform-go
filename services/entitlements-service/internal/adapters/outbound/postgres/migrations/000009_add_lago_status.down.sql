-- 000009_add_lago_status.down.sql
--
-- Reverse of 000009_add_lago_status.up.sql. Lossy — any dunning
-- state the webhook wrote is gone after a successful down. Only
-- intended for dev/CI.

DROP INDEX IF EXISTS account_plans_lago_status_stale_idx;

ALTER TABLE account_plans
    DROP CONSTRAINT IF EXISTS account_plans_lago_status_check;

ALTER TABLE account_plans
    DROP COLUMN IF EXISTS lago_status;
