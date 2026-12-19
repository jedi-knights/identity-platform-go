DROP INDEX IF EXISTS accounts_stripe_customer_id_idx;

ALTER TABLE accounts DROP COLUMN IF EXISTS stripe_customer_id;
