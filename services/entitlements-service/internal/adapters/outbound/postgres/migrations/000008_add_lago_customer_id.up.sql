-- 000008_add_lago_customer_id.up.sql
--
-- Adds accounts.lago_customer_id — the identifier Lago hands back
-- after the entitlements-service lazy customer-sync writes a Lago
-- customer for an account on first billing-portal request.
--
-- Nullable (an account exists before a user ever opens the billing
-- portal — most never will) and partial-UNIQUE when set so a
-- misbehaving sync cannot double-attach two accounts to the same
-- Lago customer. Mirrors the stripe_customer_id pattern 000005
-- established.
--
-- Composes with ADR-0019 (Lago is the billing engine) and ADR-0028
-- (catalog + hybrid check location). The field is written by the new
-- EnsureBillingPortal use case the GET /users/{user_id}/billing-portal
-- endpoint runs; nothing reads it transactionally yet, so reads live
-- in the application-layer code path next to the writes.

ALTER TABLE accounts
    ADD COLUMN IF NOT EXISTS lago_customer_id TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS accounts_lago_customer_id_idx
    ON accounts (lago_customer_id)
    WHERE lago_customer_id IS NOT NULL;
