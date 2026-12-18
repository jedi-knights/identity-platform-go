# ADR-0034: Tenant identity root — `entitlements-service.accounts`

- **Status:** Proposed
- **Date:** 2026-12-18
- **Scope:** Cross-fleet. Every backend that bills through the portal (`cutline`, `holocron`, `jk-mcp-nwsl`, `jk-mcp-ecnl`, and any future) carries a `tenant_id UUID` column. The `/internal/provision` payload defined in [ADR-0033](0033-federated-provisioning-portal.md) uses it as the natural key.

## Context

[ADR-0033](0033-federated-provisioning-portal.md) says every `/internal/provision` call from `login-ui` carries a `tenant_id` and that backends MUST treat `(tenant_id, bundle_id, stripe_session_id)` as the natural key of a provisioning record. That ADR deferred the question of *what tenant_id actually is* to this one.

Three identity roots already exist and are live in production:

| Root | Where it lives | Primary key type | Purpose |
|---|---|---|---|
| **User** | `services/identity-service/.../migrations/000001_create_users.up.sql`'s `users` table | `TEXT PRIMARY KEY` | Human or agent identity. Stamped on the `sub` claim. The auth root. |
| **Account** | `services/entitlements-service/.../migrations/000001_create_entitlements_schema.up.sql`'s `accounts` table | `UUID PRIMARY KEY DEFAULT gen_random_uuid()` | Billing root. One Lago customer (`lago_customer_id`). Multiple seats via `account_seats`. Named plan via `account_plans`. |
| **Stripe customer** | Stripe's Customer object | `cus_...` | Payment-method + address root. Attached to the Lago customer. |

[ADR-0028](0028-entitlements-model.md) already calls out the account as *"the billing/entitlement unit"* and models its relationship with users via `account_seats` (owner / admin / member roles, `UNIQUE (account_id, user_id)`). Identity-service knows the relationship exists — it carries `account_id` in the register response and in the user preferences surface (`services/identity-service/internal/adapters/inbound/http/user_preferences_handler.go` — the `active_account_id` concept).

### What non-identity backends store today

- **cutline**: `stripe_customer_id` keyed via its Phase 2 Slice 5 webhook; no notion of an entitlements-service account.
- **holocron**: nothing. JWKS trust of our issuer but no customer-side state yet.
- **MCP servers** (`jk-mcp-nwsl`, `jk-mcp-ecnl`): nothing. Audit emission is `.future`.

Without a shared tenant column, the portal fan-out has to pass *something* that identifies the billing root. Each candidate has a shape consequence:

| Candidate `tenant_id` | Problem |
|---|---|
| Stripe customer ID (`cus_...`) | Vendor-locks the primary key. A migration off Stripe (ever) costs a schema change in every participating backend. |
| User ID (`users.id`, TEXT) | Wrong for accounts with more than one user — invited collaborators, teams, agents acting on behalf of an organization. ADR-0028's `account_invites` is already live. Keys that collapse at the first teammate are a defect. |
| Account ID (`accounts.id`, UUID) | Matches what Lago already thinks the billing root is (via `lago_customer_id` on the account row). Survives payment-vendor migration. Generalizes to multi-user plans from day one. |

The account UUID is the right answer. ADR-0028 already treats it as the universal billing root inside entitlements-service; this ADR formalizes it as the **portfolio-wide tenant root** so cutline, holocron, MCP, and any future participant can agree.

## Decision

The **portfolio tenant** is `entitlements-service.accounts.id` (UUID). Every backend that bills through the portal carries a `tenant_id UUID` column; the fan-out contract from [ADR-0033](0033-federated-provisioning-portal.md) uses that UUID as the natural key of record.

### What this means per service

| Service | Change |
|---|---|
| `identity-service` | None. Still the authoritative root for `users` and auth. Issues `sub` claims; is referenced by `account_seats.user_id`. |
| `entitlements-service` | None to schema. `accounts.id` now has a cross-fleet contract — ADR-0034 promises the UUID is **stable, singular, and never reused**. Two new admin endpoints land here (see Rollout). |
| `cutline` | Add `tenant_id UUID` to the client-registry table. Nullable during backfill; NOT NULL after. |
| `holocron` | Add `tenant_id UUID` to the customer table (new — no prior schema). NOT NULL from day one. |
| `jk-mcp-nwsl`, `jk-mcp-ecnl` | Add `tenant_id UUID` to per-customer state. NOT NULL from day one. |

### The fan-out payload

`POST /internal/provision` from login-ui carries at minimum:

```json
{
  "tenant_id": "a7f3…",
  "bundle_id": "cutline-tier-2",
  "stripe_session_id": "cs_test_…"
}
```

`tenant_id` is the natural key. Backends MAY cache ancillary shapes (`stripe_customer_id`, owner-seat `user_id`), but they MUST NOT key on them.

### `tenant_id` is a lookup, not a claim

The `tenant_id` does **not** appear in access-token claims. Claims identify the **principal** — a `sub` plus [ADR-0015](0015-agent-principal-type.md)'s `actor_type` / `agent_id`. The tenant is a server-side lookup: given a `sub`, each backend asks entitlements-service "which account(s) does this subject seat on?" and gets back a UUID. This keeps access-token lifetime independent of account-membership changes: a user added to a team doesn't need a new access token.

For `client_credentials` grants, the account is looked up via the registered client's owner-seat chain: `client_registry → owner_user_id → account_seats → accounts.id`.

### Agents and accounts

[ADR-0015](0015-agent-principal-type.md) names `actor_type=agent` principals. How agents seat on accounts (as a seat under an owning human's account, as a dedicated service account, or as an org-level principal) is outside this ADR. The contract here is only that **wherever agents end up, their effective `tenant_id` resolves to an `accounts.id` UUID** — not to a new third concept.

### Not decided here

- **How agent principals are modeled in `account_seats`** — deferred to a follow-up ADR or to ADR-0015's evolution.
- **Cross-account / shared-quota bundles** — if a future product needs "org-wide quota spanning multiple accounts," that's a new ADR, not this one.
- **The cutline-fork convergence question** (plan_scope vs. bundle model) — still deferred to the Phase 4 gate per `architecture/docs/portal.md`.
- **Lago customer provisioning for brand-new accounts created via login-ui.** `accounts.lago_customer_id` is nullable per ADR-0028; the wiring belongs to the existing [ADR-0019](0019-usage-accounting-and-billing.md) path, not this one.

## Rollout

Two gate steps before Phase 1 portal code lands, and one after.

### Step 1 (entitlements-service — blocking Phase 1)

| Endpoint | Shape | Idempotency |
|---|---|---|
| `POST /admin/accounts` | Body `{stripe_customer_id, display_name}` → creates an entitlements account seeded with the Stripe customer ID, no seats attached (a billing-only shell). | Conflict on `stripe_customer_id`. Replay returns the existing row's id. |
| `GET /accounts/by-stripe-customer/{stripe_customer_id}` | → `{account_id, lago_customer_id}` or `404`. | Idempotent by construction. |

Both land on entitlements-service with unit tests. Authentication: internal JWT with scope `admin:accounts`, minted for the backfill script and (later) for `login-ui`.

### Step 2 (participating backends — blocking Phase 1)

Each backend adds a nullable `tenant_id UUID` column in a migration. Cutline's cross-reference lands via its own ADR (in the architecture repo); holocron and MCP add theirs when they land their first customer-side state tables.

### Step 3 (cutline backfill — blocking cutline flip to NOT NULL)

One-time operator script. For each row in cutline's client/customer table:

1. Read `stripe_customer_id`.
2. `GET /accounts/by-stripe-customer/{stripe_customer_id}` on entitlements-service.
3. If `404`: `POST /admin/accounts` with that Stripe customer ID → creates the billing-only shell → returns new UUID.
4. `UPDATE cutline.customers SET tenant_id = <uuid> WHERE id = <row>`.

After the script verifies all rows filled: cutline flips `tenant_id` to `NOT NULL` in a follow-up migration. This happens **before** the portal's first production checkout, so the window between "column exists nullable" and "column exists NOT NULL" never contains portal-generated traffic.

Holocron and MCP: no backfill; `NOT NULL` from day one.

### Step 4 (follow-up)

- Record `tenant_id` assignment / reassignment in the ADR-0018 audit stream. Reasonable follow-up once there's traffic.

## Consequences

**Enabled:**

- Every backend keys on the same billing root; Lago, Stripe, and entitlements-service agree on what a "tenant" is.
- The tenant key survives payment-vendor migration (Stripe → something else) because it isn't a Stripe identifier.
- Multi-user accounts (invite-a-colleague per ADR-0028's `account_invites`; agents acting for an org) work end-to-end: an invited user's `sub` resolves to the same `tenant_id`.
- The portal fan-out from ADR-0033 can be tested with a single UUID seed — no per-backend identity mapping to synthesize.

**Costs:**

- Entitlements-service becomes a **portfolio dependency** for every participating backend's provisioning path. Already true for identity-platform-go's own bundles; this ADR expands the surface. If entitlements-service is down, portal provisioning fails cleanly rather than silently wrong.
- The cutline backfill is an operator ceremony. It must sequence correctly: ship the nullable column → run the script → verify → ship NOT NULL. Missing the gap reads null rows in prod.
- Changing the `account_id` of a tenant (manual DB edit; rare and discouraged) is now a cross-fleet operation rather than a one-table edit. No planned use case for this.

**Deferred:**

- Audit record for tenant_id assignment / reassignment (ADR-0018-shaped). Follow-up.
- `account_seats`-level provisioning (granting a specific seat a bundle instead of the whole account). Not needed for Phase 1; the account is the unit.

## References

- [ADR-0015](0015-agent-principal-type.md) — human vs agent principals; relationship to accounts is deferred.
- [ADR-0019](0019-usage-accounting-and-billing.md) — the Lago customer attachment path on `accounts.lago_customer_id`.
- [ADR-0027](0027-entitlements-enforces-quota-lago-prices.md) — entitlements-service enforces quota; the account is the enforcement target.
- [ADR-0028](0028-entitlements-model.md) — the accounts + account_seats + account_plans model this ADR extends with a cross-fleet contract.
- [ADR-0033](0033-federated-provisioning-portal.md) — the fan-out that uses `tenant_id` as the natural key.
- `architecture/docs/portal.md` — portfolio-level trajectory.
