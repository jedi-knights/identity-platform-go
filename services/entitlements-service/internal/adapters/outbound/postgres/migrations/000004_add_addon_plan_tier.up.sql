-- 000004_add_addon_plan_tier.up.sql
--
-- Loosen plans.tier CHECK to accommodate the ADR-0033 portal bundles
-- (identity-platform-go architecture/docs/adr/0033-federated-provisioning-
-- portal.md + ADR-0006 holocron). The portal sells standalone
-- subscriptions (MCP tier bundles, Holocron broker tiers) that are not
-- Touchline free/coach/club tiers; 'addon' names the orthogonal model.
--
-- Why only one new value: ADR-0033 Phase 1 fan-out treats each portal
-- bundle as a self-contained subscription, not a hierarchy. If a future
-- phase needs per-vertical tiers (e.g. 'broker-starter', 'broker-pro') the
-- resolver can read the plan's _bundle_ code instead of adding tier values
-- that duplicate catalog data.
--
-- CHECK constraints in Postgres have auto-generated names when declared
-- inline on CREATE TABLE. The 000001 migration used inline syntax so the
-- constraint is named plans_tier_check. DROP + ADD is the only way to
-- change the predicate; a direct ALTER CONSTRAINT ... CHECK is not
-- supported.

ALTER TABLE plans DROP CONSTRAINT plans_tier_check;
ALTER TABLE plans
    ADD CONSTRAINT plans_tier_check
    CHECK (tier IN ('free', 'coach', 'club', 'addon'));
