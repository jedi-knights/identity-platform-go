-- 000008_add_lago_customer_id.down.sql
--
-- Reverse of 000008_add_lago_customer_id.up.sql. Lossy — any
-- lago_customer_id references the application wrote are gone after a
-- successful down; only intended for dev/CI.

DROP INDEX IF EXISTS accounts_lago_customer_id_idx;

ALTER TABLE accounts
    DROP COLUMN IF EXISTS lago_customer_id;
