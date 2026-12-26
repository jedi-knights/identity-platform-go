-- 000007_add_auto_provision_on_signup.down.sql
--
-- Reverse of 000007_add_auto_provision_on_signup.up.sql. Lossy —
-- any per-plan flag state the operator set is gone after a successful
-- down; only intended for dev/CI.

DROP INDEX IF EXISTS plans_auto_provision_idx;

ALTER TABLE plans
    DROP COLUMN IF EXISTS auto_provision_on_signup;
