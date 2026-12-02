# example-resource-service — Claude Context

## What This Service Does

Reference implementation of a resource server that consumes tokens issued by auth-server. Demonstrates RFC 6750 Bearer token usage, two-layer authorization (scope + policy), and the introspection-based revocation check.

---

## Two Authentication Middleware Options

Both are in `adapters/inbound/http/middleware.go`. Which one runs is wired in `container.go` based on env vars.

| Middleware | Env Var Required | Revocation Support |
|-----------|-----------------|-------------------|
| `IntrospectionAuthMiddleware` | `RESOURCE_INTROSPECTION_URL` | Yes — calls token-introspection-service on every request |
| `JWTAuthMiddleware` | None (fallback) | **No** — cannot detect revoked tokens until JWT expires |

**This is the most important thing to understand about this service.** If `RESOURCE_INTROSPECTION_URL` is not set, revoked tokens remain valid here until their expiry. For development without the full stack, this is acceptable. For any production-like deployment, always configure introspection.

---

## Two-Layer Authorization

Authorization is evaluated in sequence:

1. **Scope** (local, free): does this token have the required scope? Handled by `RequireScopeMiddleware`. Failure → `403 Forbidden` with `insufficient_scope`.
2. **Policy** (outbound, optional): is this specific subject permitted on this resource/action? Handled via `ports.PolicyChecker` → `authorization-policy-service`. When `RESOURCE_POLICY_URL` is unset, this layer is skipped and scope alone gates access.

Scope validates token capability ("can this token do reads?"); policy validates subject identity ("is this particular client/user allowed to read this resource?"). They serve different purposes — do not collapse them.

---

## Context Keys

After authentication middleware runs, the following are available in `r.Context()`:

| Key | Value |
|-----|-------|
| `contextKeySubject` | Subject claim from token |
| `contextKeyScopes` | `[]string` of scope values |
| `contextKeyClientID` | `client_id` claim |
| `contextKeyPermissions` | `[]string` of permissions (nil when absent — pre-RBAC tokens) |
| `contextKeyAcr` | Authentication-context-class-reference value (RFC 9470, ADR-0024 in auth-server), `""` when the introspector has none to offer |
| `contextKeyCNFJKT` | RFC 9449 DPoP confirmation thumbprint (RFC 9449, ADR-0025 in auth-server), `""` when the token is not DPoP-bound or the introspector has no `cnf.jkt` to offer |

Handlers must handle the case where `contextKeyPermissions` is nil — not all tokens carry RBAC claims.

---

## Step-Up Authentication (RFC 9470, ADR-0024)

`RequireACRMiddleware(requiredACR string)` gates a route on `contextKeyAcr` equaling `requiredACR`, demonstrated on `GET /resources/sensitive` (`RequireACRMiddleware("pwd")` layered under `RequireScopeMiddleware("read")`). Unlike `RequireScopeMiddleware`, both "absent from context" and "present but mismatched" collapse into the same `401 insufficient_user_authentication` challenge — RFC 9470 doesn't distinguish those two cases the way scope's authorization concept distinguishes 401 from 403.

**This mechanism has no live data source in the standard deployment today.** `IntrospectionAuthMiddleware` copies `result.Acr` into context unconditionally, but the documented default introspector — `token-introspection-service` — validates JWTs entirely locally and never calls auth-server, so it has no `acr` to offer regardless of configuration. `RequireACRMiddleware` is real, unit-tested code (`middleware_test.go`) that would light up automatically if a future `ports.TokenIntrospector` implementation sourced `Acr` (e.g., one that calls auth-server's own `/oauth/introspect` for this field). See auth-server's ADR-0024 for the full reasoning.

## Proof-of-Possession (RFC 9449, ADR-0025)

`RequireDPoPMiddleware` (in `dpop.go`) enforces DPoP whenever the token itself is bound — unlike `RequireScopeMiddleware`/`RequireACRMiddleware`, it takes no "requiredness" parameter; it reads `contextKeyCNFJKT` and is a no-op when empty (ordinary bearer token), or requires and validates a matching `DPoP` request header when non-empty. Demonstrated on `GET /resources/dpop-protected`.

**This mechanism has no live data source in the standard deployment today**, for the same reason `RequireACRMiddleware` doesn't (see ADR-0024): `token-introspection-service`, the documented default introspector, validates JWTs entirely locally and never calls auth-server, so it has no `cnf.jkt` to offer regardless of configuration. `RequireDPoPMiddleware` is real, unit-tested code that would light up automatically if a future `ports.TokenIntrospector` implementation sourced `CNFJKT`. Deliberately does **not** implement a `jti` replay cache at this layer — see the ADR's stated scope cut.

---

## RFC 6750 Compliance

- Missing or malformed `Authorization` header → `401` with `WWW-Authenticate: Bearer realm="..."`.
- Invalid/revoked token → `401` with `WWW-Authenticate: Bearer realm="...", error="invalid_token"`.
- Insufficient scope → `403` with `error="insufficient_scope"` (not `401` — the identity is known, just unauthorized).
- Introspection service error → `500` with `error="server_error"`.

**Every one of those headers is built by `challenge` in `challenge.go`** — not assembled inline. Before ADR-0031 the same string was hand-built at ten call sites and had drifted into four variants; centralising it is what makes the RFC 9728 `resource_metadata` parameter reliable, since a new rejection path now gets it by construction. The zero `challenge{}` emits no `resource_metadata`, which is what every existing unit test passes.

Two shapes, deliberately: `bearer()` emits `realm` (RFC 6750 §3), `dpop()` emits `algs` and no realm (RFC 9449 §7.1's examples, and the shape this service already emitted). The scheme is the signal that tells a client whether to retry with a different token or with a proof — do not collapse the two.

---

## Protected Resource Metadata (RFC 9728, ADR-0031)

`GET /.well-known/oauth-protected-resource` is served **unauthenticated** (registered on the mux ahead of the auth middleware, like `GET /health`) and cached `public, max-age=3600`. It is the symmetric half of auth-server's ADR-0012 discovery documents: a client holding only this service's URL reads its 401, follows `resource_metadata`, learns the authorization server, and then reads *that* server's metadata.

**Path insertion, not suffixing.** RFC 9728 §3.1 puts the well-known segment between the host and the resource's path, so `https://api.example.com/v1` publishes at `/.well-known/oauth-protected-resource/v1` — **not** `/v1/.well-known/...`. `domain.WellKnownPath` implements it; `routes.go` registers both the exact and prefix patterns so the inserted shape resolves, and the handler answers on exactly one path and 404s everything else under the prefix. A request for another resource's path must not receive this resource's document.

**The document is generated, never hand-authored** (ADR-0012's discipline, same reason): every value comes from the config that drives actual request handling, so it cannot drift from behaviour. `resource` is `RESOURCE_JWT_AUDIENCE` — the same value the auth middleware validates `aud` against, so "the token's audience" and "the resource's identifier" cannot disagree. `scopes_supported` derives from `scopeByRoute` in `routes.go`, which is also what `NewRouter` reads to wire `RequireScopeMiddleware`; a route registered without a declared scope panics at router construction. That structural guarantee replaces ADR-0031's proposed startup equality check, which would only have compared a value against itself.

**Degradation**: with `RESOURCE_JWT_AUDIENCE` unset (the HS256 standalone-dev fallback) there is no identifier to publish — the well-known route is not registered and every `WWW-Authenticate` keeps its exact pre-ADR-0031 bytes. A `resource_metadata` pointing at an unregistered route would send a client to a 404. An identifier that *is* set but malformed is a startup failure, not a degraded mode.

**Members deliberately not emitted** — each for a reason in ADR-0031's Fields section, two worth repeating because they look like obvious additions:

- `jwks_uri` means keys the *resource* signs its own responses with. This service signs nothing. `RESOURCE_JWT_JWKS_URL` holds the **authorization server's** verification keys; emitting it would point clients at the wrong party's key set. **Do not "fix" this.**
- `authorization_details_types_supported` would claim this service checks RFC 9396 `authorization_details`. There is no RAR-aware middleware here, so the claim would be false in the direction that matters.

`dpop_bound_access_tokens_required` is emitted as `false` (no `omitempty`) because DPoP is enforced per route here, not service-wide. RFC 9728 has no per-route granularity, so a client cannot discover that `GET /resources/dpop-protected` is special — it finds out from the 401. The `acr` requirement on `GET /resources/sensitive` has **no RFC 9728 member at all**; RFC 9470 communicates it in the challenge at request time. Do not go looking for a field to put it in.

---

## Outbound Dependencies

| Port | Env Var | Fallback |
|------|---------|---------|
| `ports.TokenIntrospector` | `RESOURCE_INTROSPECTION_URL` | `JWTAuthMiddleware` (local JWT validation) |
| `ports.PolicyChecker` | `RESOURCE_POLICY_URL` | Scope-only authorization |
