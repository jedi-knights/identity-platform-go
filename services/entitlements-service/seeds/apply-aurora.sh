#!/usr/bin/env bash
# Apply the Aurora entitlements catalog seed to Postgres.
#
# Independent of apply.sh (which applies the Touchline seed) so each
# product's seed can evolve on its own cadence and so the row-count
# assertions below are specific to Aurora.
#
# Idempotent — aurora-catalog.sql uses ON CONFLICT throughout, safe
# to re-run.
#
# Requires:
#   ENTITLEMENTS_DATABASE_URL   — Postgres connection string
#   psql (from postgresql-client)
#   migrations 000001 .. 000006 applied (000006 adds plans.trial_days)
#
# Usage (from repo root):
#   export ENTITLEMENTS_DATABASE_URL="postgres://user:pass@host:5432/entitlements"
#   ./services/entitlements-service/seeds/apply-aurora.sh [--dry-run]
#
# Exit codes:
#   0  seed applied (or no-op on re-run)
#   2  Postgres unreachable
#   3  seed SQL raised an error
#   4  post-seed row count assertions failed

set -euo pipefail

: "${ENTITLEMENTS_DATABASE_URL:?set ENTITLEMENTS_DATABASE_URL}"

SEED_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SEED_FILE="$SEED_DIR/aurora-catalog.sql"

DRY_RUN=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[seed:aurora] %s\n' "$*"; }

log "checking Postgres reachability"
if ! psql "$ENTITLEMENTS_DATABASE_URL" -c 'SELECT 1' >/dev/null 2>&1; then
  log "Postgres unreachable — check ENTITLEMENTS_DATABASE_URL"
  exit 2
fi

log "verifying schema is present"
missing=$(psql "$ENTITLEMENTS_DATABASE_URL" -tA -c "
  SELECT string_agg(t, ', ')
  FROM (VALUES ('resources'),('bundles'),('bundle_resources'),
               ('plans'),('plan_bundles')) v(t)
  WHERE NOT EXISTS (
    SELECT 1 FROM information_schema.tables
    WHERE table_schema='public' AND table_name=v.t
  );")
if [[ -n "$missing" ]]; then
  log "schema missing tables: $missing — run 000001 migration first"
  exit 3
fi

log "verifying plans.trial_days exists (000006 migration applied)"
has_trial=$(psql "$ENTITLEMENTS_DATABASE_URL" -tA -c "
  SELECT COUNT(*) FROM information_schema.columns
  WHERE table_name='plans' AND column_name='trial_days';")
if [[ "$has_trial" != "1" ]]; then
  log "plans.trial_days missing — run 000006 migration first"
  exit 3
fi

log "verifying plans.auto_provision_on_signup exists (000007 migration applied)"
has_autoprov=$(psql "$ENTITLEMENTS_DATABASE_URL" -tA -c "
  SELECT COUNT(*) FROM information_schema.columns
  WHERE table_name='plans' AND column_name='auto_provision_on_signup';")
if [[ "$has_autoprov" != "1" ]]; then
  log "plans.auto_provision_on_signup missing — run 000007 migration first"
  exit 3
fi

log "verifying plans.tier CHECK accepts 'addon' (000004 migration applied)"
addon_ok=$(psql "$ENTITLEMENTS_DATABASE_URL" -tA -c "
  SELECT COUNT(*) FROM pg_constraint
  WHERE conname = 'plans_tier_check'
    AND pg_get_constraintdef(oid) LIKE '%''addon''%';")
if [[ "$addon_ok" != "1" ]]; then
  log "plans.tier CHECK does not accept 'addon' — run 000004 migration first"
  exit 3
fi

if [[ $DRY_RUN -eq 1 ]]; then
  log "--dry-run: skipping seed apply. Would psql -f $SEED_FILE"
else
  log "applying seed: $SEED_FILE"
  if ! psql "$ENTITLEMENTS_DATABASE_URL" -v ON_ERROR_STOP=1 -f "$SEED_FILE" >/tmp/seed-aurora-out 2>&1; then
    log "seed failed:"
    cat /tmp/seed-aurora-out
    exit 3
  fi
fi

log "verifying Aurora catalog rows are present"
counts=$(psql "$ENTITLEMENTS_DATABASE_URL" -tA -F$'\t' -c "
  SELECT
    (SELECT count(*) FROM resources WHERE code LIKE 'app:aurora' OR code LIKE 'feature:aurora:%'),
    (SELECT count(*) FROM bundles WHERE code = 'aurora-core'),
    (SELECT count(*) FROM plans WHERE code = 'aurora-pro' AND trial_days = 7);")
IFS=$'\t' read -r n_res n_bun n_plan <<< "$counts"

log "aurora resources=$n_res bundles=$n_bun plans=$n_plan"

# Minimums the seed defines.
ok=1
check() {
  local name="$1" actual="$2" min="$3"
  if [[ "$actual" -lt "$min" ]]; then
    log "  $name: $actual < expected minimum $min"
    ok=0
  fi
}
check aurora_resources "$n_res"  6
check aurora_bundles   "$n_bun"  1
check aurora_plans     "$n_plan" 1

if [[ $ok -ne 1 ]]; then
  log "assertion failure — seed appears incomplete"
  exit 4
fi

log "aurora seed applied and verified"
