-- 000004_add_addon_plan_tier.down.sql
--
-- Reverts the CHECK loosening from 000004.up. Any plans.tier='addon'
-- row must be removed before this down migration runs; a lingering
-- addon row would violate the restored CHECK.
--
-- The DELETE below is deliberately NOT guarded by cascade on
-- account_plans (account_plans → plans is ON DELETE RESTRICT per
-- 000001). An operator running this down on a database where a
-- customer has an active portal subscription will see the DELETE
-- fail with a FK violation — surfacing the real question the
-- operator needs to answer ("we have paying portal customers; are
-- you sure?") rather than silently dropping them.
--
-- plan_bundles rows cascade on DELETE from plans (ON DELETE CASCADE
-- per 000001), so once a portal plan has no active account_plans
-- reference its removal + mapping teardown is one statement.

DELETE FROM plans WHERE tier = 'addon';

ALTER TABLE plans DROP CONSTRAINT plans_tier_check;
ALTER TABLE plans
    ADD CONSTRAINT plans_tier_check
    CHECK (tier IN ('free', 'coach', 'club'));
