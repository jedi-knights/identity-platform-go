# ADR-0033: Federated provisioning portal

- **Status:** Proposed
- **Date:** 2026-12-18
- **Scope:** `services/login-ui` and the inter-service contract between it and the non-identity backends (`cutline`, `holocron`, `jk-mcp-nwsl`, `jk-mcp-ecnl`). Builds on [ADR-0011](0011-login-ui-service.md), [ADR-0018](0018-agent-audit-event-schema.md), [ADR-0019](0019-usage-accounting-and-billing.md), [ADR-0027](0027-entitlements-enforces-quota-lago-prices.md), and [ADR-0028](0028-entitlements-model.md).

## Context

The portfolio now ships four paying surfaces, each with its own provisioning onramp:

1. **identity-platform-go's own services** — OAuth client issuance, token introspection, example resource, MCP access gates. Customer provisioning today: operator uses `cmd/auth-admin`, or clients self-register via RFC 7591 (ADR-0013). Entitlements run through `entitlements-service` per ADR-0027 / 0028. Audit → `jk-metering` → Lago is the metering pipeline (ADR-0019).
2. **cutline** (sports-data API). Customer provisioning today: the customer visits cutline's own Stripe Checkout, cutline's webhook provisions a client in cutline's registry, `plan_scope` (`tier:pro`, `sport:soccer-women`, `div:d1`, `feature:…`, `history-depth:N`) is projected into every token. Cutline runs its own copy of auth-server / client-registry / token-introspection (Phase 1 deployed 2026-11-25; see cutline `docs/auth-platform.md`). Phase 2 Slices 1–7 merged — durable registry, Redis tokens, per-client rate limits, `billing.usage_events`, Stripe Checkout + webhook provisioning, invoice lifecycle + 72h grace + 402 enforcement, business metrics.
3. **holocron managed broker**. Customer provisioning: none today. Broker accepts JWTs via JWKS (`HOLOCRON_AUTH_JWKS_URL`) and would trust the identity-platform-go issuer.
4. **MCP servers** (`jk-mcp-nwsl`, `jk-mcp-ecnl`). Customer provisioning: none today. Audit emission is `.future` in the architecture repo's operator-runbook.

### The scaffolding that already exists in `login-ui`

Plan-selection + checkout + provisioning are already wired to a **single** backend:

| Surface | File |
|---|---|
| Plan picker template | `services/login-ui/internal/adapters/inbound/http/templates/plans.html` |
| Checkout handler | `services/login-ui/internal/adapters/inbound/http/provision_plan_test.go` (401 lines) + the handler it exercises |
| Billing paths | `services/login-ui/internal/adapters/inbound/http/billing_test.go` (267 lines) |
| Outbound port | `services/login-ui/internal/ports/outbound.go` — `AccountPlanActivator` (singular) |
| Adapter | `services/login-ui/internal/adapters/outbound/entitlementsservice/plan_activator.go` — calls `POST /accounts/{account_id}/plans` on entitlements-service |

The existing adapter already encodes the idempotency contract this ADR generalizes: *"The remote endpoint is idempotent on (account_id, plan_code), so a caller-side retry after a lost response converges rather than producing a duplicate"* (`plan_activator.go:19-24`). The handler's retry machinery and partial-failure shape are proven in `provision_plan_test.go`'s `fakePlanActivator` — the loop and tier-branching logic exist today.

What's missing is **fan-out**: one checkout producing provisioning calls to multiple backends, with one Stripe subscription tying it together.

### Two auth architectures already in production

Neither stack is wrong for its domain, which is why this ADR does not try to merge them.

| Dimension | identity-platform-go stack | cutline stack |
|---|---|---|
| Customer identity | identity-service users + entitlements-service accounts | cutline client-registry (Stripe-customer-keyed) |
| Entitlement storage | entitlements-service Postgres bundles (ADR-0028) | `plan_scope` dimensions projected into JWT at mint time |
| Billing pricing | Lago priced per BM; audit events via jk-metering | Lago priced per BM; `billing.usage_events` + hourly aggregator |
| Stripe ownership | not yet wired end-to-end | cutline owns the Stripe Subscription; invoice lifecycle + 72h grace + 402 are its webhook's job |
| Audit shape | ADR-0018 via `go-platform/audit/durable` | ADR-0018-conformant |

identity-platform-go's seat + bundle model fits both human and agent principals (ADR-0015 / 0028). Cutline's scope model fits a data API where price depends on which leagues + divisions a customer can read. A unification ADR that teaches entitlements-service to express cutline's six-dimensional scope would be a multi-quarter project, and — until a customer actually wants a cross-stack shared-quota bundle — the cost is unpaid for.

## Decision

Make `services/login-ui` the **federated portal** for the portfolio.

### 1. login-ui owns the Stripe surface

One Stripe Customer per tenant. One Stripe Subscription per tenant. Each service bundle the tenant has activated is a **line item** on that subscription. login-ui creates and mutates both. Cutline's existing Stripe webhook is refactored from "Stripe Subscription owner" to "Stripe Subscription consumer": it reads events on a subscription it did not open and reconciles only its own line items (companion ADR to be written in the architecture repo).

### 2. Participating backends expose two internal endpoints

Every backend that bills through the portal exposes:

- `POST /internal/provision` — idempotent on `(tenant_id, bundle_id, stripe_session_id)`. Reserves a client row, returns the backend-side identifiers (OAuth client credentials, cutline API key, holocron client principal) once the Stripe session is paid.
- `POST /internal/subscription_event` — receives forwarded Stripe `invoice.*` and `customer.subscription.*` events for that backend's line items so it can drive its local grace / 402 enforcement without talking to Stripe directly. (Cutline's Phase 2 Slice 5 grace machinery is reused as-is; the trigger just changes from "I own this subscription" to "I was told about it.")

Both endpoints authenticate with a JWT issued by this platform's `auth-server` scoped `portal:provision`, minted exclusively for login-ui's service account. Each backend already runs a JWKS adapter against this issuer (cutline per its `docs/auth-platform.md`; holocron per `HOLOCRON_AUTH_JWKS_URL`). Compromise of a login-ui replica is bounded by the scope's blast radius ("can provision and forward lifecycle events") and recoverable via `token-introspection-service` revocation — no new mTLS, no new shared secret.

### 3. login-ui gains three outbound ports

Alongside the existing singular `AccountPlanActivator` (which stays — it is the entitlements-service adapter):

- `ServiceProvisioner` — the generic shape calling `/internal/provision`. Implementations live under `services/login-ui/internal/adapters/outbound/<service>service/`. `entitlementsservice.PlanActivator` satisfies it unchanged for OAuth, MCP, and Holocron bundles (entitlements-service's `POST /accounts/{account_id}/plans` is the identity-platform-go backend's `/internal/provision`).
- `StripeSubscriptionOwner` — opens the tenant's Stripe Subscription on first checkout, adds/removes line items on subsequent plan changes.
- `SubscriptionEventDispatcher` — fans out forwarded Stripe lifecycle events to each affected backend's `/internal/subscription_event`.

### 4. One aggregator, one orchestration path

A new `internal/usecase/checkout/aggregator.go` composes selected bundles → one Stripe Checkout Session with N line items. On `checkout.session.completed`, it calls each `ServiceProvisioner.Activate` in parallel, reusing the retry-and-idempotency semantics proven in `provision_plan_test.go`'s `fakePlanActivator`. Partial failure is tolerated: provisioners whose bundles failed keep their per-backend pending state, and login-ui retries with the same `stripe_session_id` until success. The idempotency key is `(tenant_id, bundle_id, stripe_session_id)`; backends MUST treat it as a natural key.

### 5. The existing entitlements-service path extends by seed data

No schema change in entitlements-service. MCP bundles (`mcp-nwsl-tier-1`, `mcp-ecnl-tier-1`, …) and Holocron bundles (`holocron-broker-starter`, `holocron-broker-pro`) are rows added to the ADR-0028 catalog. The `PlanActivator` in `services/login-ui/internal/adapters/outbound/entitlementsservice/plan_activator.go:15-17`'s compile-time port check keeps working; the aggregator just hands it a wider set of bundle IDs.

### 6. Lago stays per-backend

Each backend maintains its own Lago customer and subscription. The unification happens Stripe-side (one subscription, one invoice) and on the read side (dashboard aggregates across Lago subscriptions keyed by `tenant_id` — Phase 2 work). Lago continues to be the per-service pricing + metering truth, and `jk-metering`'s poll → Lago path is unchanged.

### 7. Tenant identity

A separate ADR codifies that `identity-service` is the universal tenant root and all backends store `tenant_id` from it as a foreign-key column. This ADR assumes that: every `/internal/provision` call carries `tenant_id` from identity-service.

### Not decided here

- **The cutline-fork convergence question** is deferred to a decision gate (see `architecture/docs/portal.md` Phase 4). This ADR explicitly keeps cutline's internal identity and `plan_scope` projection model in place.
- **The dashboard UX (Phase 2) and self-serve plan changes (Phase 3)** follow this ADR but are their own work.
- **Billing-identity in `jk-metering`** (`METERING_BILLING_IDENTITY=subject|actor|client`) continues to be configured per service. The shim's contract is unchanged.
- **How a customer whose `tenant_id` predates `identity-service` as the universal root gets migrated.** Backfill is a one-time operator task; the ADR codifying `tenant_id` as a canonical column owns the migration recipe, not this one.

## Rollout

Phase 1 (this ADR's first delivery, ~3–4 weeks):

| Change | Where |
|---|---|
| Add `ServiceProvisioner`, `StripeSubscriptionOwner`, `SubscriptionEventDispatcher` ports | `services/login-ui/internal/ports/outbound.go` |
| Extend plan picker to a service catalog grouped by product family | `services/login-ui/internal/adapters/inbound/http/templates/plans.html` |
| New checkout aggregator | `services/login-ui/internal/usecase/checkout/aggregator.go` (new) |
| New unified Stripe webhook listener | `services/login-ui/internal/adapters/inbound/stripewebhook/handler.go` (new) |
| New cutline adapter | `services/login-ui/internal/adapters/outbound/cutlineservice/plan_activator.go` (new) |
| New holocron adapter | `services/login-ui/internal/adapters/outbound/holocronservice/plan_activator.go` (new) |
| Seed MCP + Holocron bundles into the existing catalog | `services/entitlements-service/` (seed data only) |

Backend-side changes are the subject of companion ADRs in the architecture repo (cross-portfolio contracts; cutline and holocron do not currently maintain ADR directories):

- `architecture/docs/adr/0005-...` — cutline's `/internal/provision`, `/internal/subscription_event`, and the Stripe-subscription-consumer refactor.
- `architecture/docs/adr/0006-...` — holocron's audit emission (ADR-0018 conformance) and portfolio billing metrics.

The MCP servers' `.future` audit wiring is pre-existing conformance work against ADR-0018, not a new decision.

## Consequences

**Enabled:**

- One customer-facing surface; one checkout; one Stripe charge per cycle; one dashboard.
- Each backend keeps its internal model unchanged — no migration risk to cutline's live revenue (Phase 2 Slices 1–7).
- Adding a sixth service to the portal is additive: implement `ServiceProvisioner` + `/internal/subscription_event` + seed a bundle in entitlements-service.
- login-ui is a thin orchestrator — the only state it owns is a pending-session Redis record and the Stripe Customer mapping. It can be rebuilt from Stripe + per-backend state.

**Costs:**

- Stripe sees one Subscription per tenant; the webhook fan-out must forward lifecycle events to each affected backend. A dropped forward means a backend doesn't learn about a payment failure. Mitigation: `/internal/subscription_event` is idempotent on `(subscription_id, stripe_event_id)`, and login-ui replays failed forwards from a pending queue (same Redis the pending Checkout session lives in).
- Lago is **not** unified. A customer who cancels one bundle still has `N-1` live Lago subscriptions. The dashboard reconciles this; operators who read Lago directly see per-service state.
- cutline's `cmd/auth-admin` CLI continues to work for direct provisioning during the transition. Operator-run signups remain possible; this ADR does not retire the admin path.

**Deferred:**

- Cross-backend shared quota (e.g., "every OAuth client gets 1k cutline calls / month"). Only signal that would force the convergence gate.
- Partial-outage degraded signup UX ("3 of 4 backends ready") — belongs to the Phase 2 dashboard work.
- Portal-level RBAC (who can modify a tenant's bundle set). login-ui's existing session model governs this; no new ADR needed.

## References

- [ADR-0011](0011-login-ui-service.md) — login-ui as the unified user-facing surface.
- [ADR-0013](0013-dynamic-client-registration.md) — RFC 7591; `portal:provision` is a service-account scope minted via this path.
- [ADR-0018](0018-agent-audit-event-schema.md) — the audit shape every backend emits.
- [ADR-0019](0019-usage-accounting-and-billing.md) — the billing pipeline this ADR lights up end-to-end.
- [ADR-0027](0027-entitlements-enforces-quota-lago-prices.md) — entitlements-service enforces quota at introspection time; the portal is additive.
- [ADR-0028](0028-entitlements-model.md) — the bundle catalog MCP + Holocron reuse without schema change.
- [ADR-0029](0029-reliable-horizontal-scalability-no-spofs.md) — login-ui must run with ≥2 replicas, including when playing the portal role.
- `architecture/docs/portal.md` — portfolio-level trajectory.
- `architecture/docs/adr/0005-...` (planned) — cutline externally-owned-subscription contract.
- `architecture/docs/adr/0006-...` (planned) — holocron audit + billing contract.
- cutline `docs/auth-platform.md` — the stack this ADR federates with rather than replacing.
