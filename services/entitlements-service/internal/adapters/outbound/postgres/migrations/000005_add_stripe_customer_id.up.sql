-- Add stripe_customer_id to accounts (ADR-0034 Step 1 / portal Phase 1).
--
-- The portal's admin surface (POST /admin/accounts, GET /accounts/by-
-- stripe-customer/{id}) needs to key on Stripe's customer identifier
-- so cutline's one-time backfill (ADR-0005 §4) can map every row in
-- cutline.customers.stripe_customer_id onto an accounts.id UUID. The
-- column is nullable (personal accounts created via identity-service
-- do not yet have a Stripe customer attached) but UNIQUE where set,
-- so a crossed-wire portal call cannot double-attach.

ALTER TABLE accounts
  ADD COLUMN IF NOT EXISTS stripe_customer_id TEXT;

-- Partial UNIQUE: multiple rows may leave stripe_customer_id NULL, but
-- two rows may not share the same non-NULL value. Mirrors the
-- partial-unique pattern already used for user_id in migration
-- 000002.
CREATE UNIQUE INDEX IF NOT EXISTS accounts_stripe_customer_id_idx
  ON accounts (stripe_customer_id)
  WHERE stripe_customer_id IS NOT NULL;
