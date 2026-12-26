-- Aurora entitlements catalog seed.
-- Idempotent: every INSERT uses ON CONFLICT so safe to re-run.
--
-- Scope: Aurora ships with one paid plan, "Aurora Pro", that carries
-- a 7-day trial (migration 000006). There is intentionally NO free
-- tier — per the landing copy "Free for 7 days · No credit card to
-- start", the trial is the free-access window and conversion to
-- billed state happens via Lago when the trial expires.
--
-- Composes with:
--   ADR-0019  — Lago/Stripe billing stack
--   ADR-0028  — catalog lives here; plan.code matches Lago plan.code
--   ADR-0033  — tier=addon for standalone (non-Touchline) products
--   migration 000006 — plans.trial_days column
--
-- Lago alignment: the matching Lago plan code is `aurora-pro`. Keep
-- the two catalogs in lockstep (edit this file and Lago together);
-- a drift between entitlements-service and Lago will show up as
-- ActivatePlan 404s on signup.

BEGIN;

-- =============================================================================
-- RESOURCES
-- =============================================================================

INSERT INTO resources (code, display_name, category, description) VALUES
  ('app:aurora',
   'Aurora',
   'app',
   'Personal thoughts / journals / planning app. jedi-knights.tech/aurora.'),

  ('feature:aurora:thoughts',
   'Aurora: Thoughts',
   'feature',
   'Quick-capture surface. One textarea, Ctrl+Enter to save.'),

  ('feature:aurora:journals',
   'Aurora: Journals',
   'feature',
   'Longer entries grouped by date and topic.'),

  ('feature:aurora:planning',
   'Aurora: Planning',
   'feature',
   'Todos and events against a date. Day / Week / Month views.'),

  ('feature:aurora:promote',
   'Aurora: Promote flow',
   'feature',
   'Cross-mode action that turns a thought into a journal entry or a planned task.'),

  ('feature:aurora:export',
   'Aurora: Export my data',
   'feature',
   'Client-side JSON download of all workspace state (GDPR Art. 20).')
ON CONFLICT (code) DO NOTHING;

-- =============================================================================
-- BUNDLES
-- =============================================================================

INSERT INTO bundles (code, display_name, description) VALUES
  ('aurora-core',
   'Aurora Core',
   'Everything Aurora ships today: the three workspace modes, the promote flow, and client-side data export.')
ON CONFLICT (code) DO NOTHING;

INSERT INTO bundle_resources (bundle_id, resource_id)
SELECT b.id, r.id
FROM bundles b
CROSS JOIN resources r
WHERE b.code = 'aurora-core'
  AND r.code IN (
    'app:aurora',
    'feature:aurora:thoughts',
    'feature:aurora:journals',
    'feature:aurora:planning',
    'feature:aurora:promote',
    'feature:aurora:export'
  )
ON CONFLICT (bundle_id, resource_id) DO NOTHING;

-- =============================================================================
-- PLANS
-- =============================================================================
--
-- One plan: aurora-pro. tier=addon follows ADR-0033 (standalone
-- subscriptions outside the Touchline tier hierarchy). seat_allowance=1
-- because Aurora is personal — each user has their own workspace,
-- no multi-seat accounts. trial_days=7 pins the trial window the
-- landing advertises.

INSERT INTO plans (code, display_name, tier, seat_allowance, trial_days, auto_provision_on_signup) VALUES
  ('aurora-pro', 'Aurora Pro', 'addon', 1, 7, TRUE)
ON CONFLICT (code) DO UPDATE SET
  display_name             = EXCLUDED.display_name,
  tier                     = EXCLUDED.tier,
  seat_allowance           = EXCLUDED.seat_allowance,
  trial_days               = EXCLUDED.trial_days,
  auto_provision_on_signup = EXCLUDED.auto_provision_on_signup,
  updated_at               = now();

INSERT INTO plan_bundles (plan_id, bundle_id)
SELECT p.id, b.id
FROM plans p
CROSS JOIN bundles b
WHERE p.code = 'aurora-pro' AND b.code = 'aurora-core'
ON CONFLICT (plan_id, bundle_id) DO NOTHING;

COMMIT;
