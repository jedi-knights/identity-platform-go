# ADR-0031: Protected Resource Metadata (RFC 9728)

**Status**: Proposed
**Date**: 2026-12-02

## Context

ADR-0012 gave `auth-server` two discovery documents, so any client holding the issuer URL can learn every endpoint, grant type, and algorithm without documentation. The symmetric half is missing: a client holding a **resource server's** URL can learn nothing at all. `example-resource-service` publishes no metadata. To call it you must already know that `https://auth.example.com` is its authorization server, that `read` and `write` are the scopes that gate it, that the token must carry its audience, and that `GET /resources/dpop-protected` wants a DPoP proof. None of that is discoverable; all of it currently lives in prose.

For a conventional integration that is a paragraph of setup instructions. For the scenario this platform exists to demonstrate — an agent pointed mid-task at a service nobody registered with — it is a hard stop. The agent gets a 401 and has nowhere to go.

RFC 9728 closes exactly that loop, and the pieces it needs are already in place here:

- **The 401 is already well-formed.** `middleware.go` sets `WWW-Authenticate` on every rejection path — `error="invalid_token"` (lines 66, 73, 123), `error="server_error"` (line 61), `error="insufficient_scope", scope="…"` (lines 169-173), and bare `Bearer realm="example-resource-service"` (lines 155, 258, 265). RFC 9728 §5.1 adds one parameter to those headers, `resource_metadata`, pointing at the document. The challenge mechanism this builds on is already correct per RFC 6750 §3.1.
- **The service already knows its own identifier.** `RESOURCE_JWT_AUDIENCE` (`config.go:82`) is the value `NewRouter` threads into every auth middleware for `aud` validation (`routes.go:27`). That is precisely RFC 9728's required `resource` field.
- **It already knows its authorization server.** `RESOURCE_JWT_ISSUER` (`config.go:86`) is validated against `iss` on the local paths per RFC 8725 §3.8.
- **It already serves an unauthenticated route.** `GET /health` is registered on the same mux ahead of the auth middleware (`routes.go:31`), so an unauthenticated well-known endpoint needs no new pattern.
- **Its capabilities are real and specific.** `RequireScopeMiddleware("read")` / `("write")`, `RequireACRMiddleware("pwd")`, and `RequireDPoPMiddleware` are wired per route (`routes.go:48-79`). Every one of those corresponds to a metadata field.

RFC 9728 is a published Proposed Standard, and the MCP Authorization profile names it as required — the discovery step that makes "meet a server you have never seen" possible at all. Together with ADR-0030 (resource indicators) it covers two of the three pieces that profile calls for; client ID metadata documents remain open.

One asymmetry worth stating up front, because it determines where the document is served from: authorization-server metadata describes a *server*, and ADR-0012 could therefore generate it once at startup inside `auth-server`. Protected-resource metadata describes a *resource*, and there is one document per protected resource — not per deployment, and not per authorization server. It belongs in `example-resource-service`, and `auth-server` must not grow an endpoint that speaks for resources it does not own.

## Decision

Serve `GET /.well-known/oauth-protected-resource` from `example-resource-service`, unauthenticated and cacheable, generated at startup from the running configuration.

The ADR-0012 generation discipline carries over unchanged and for the same reason: every value is derived from the config that drives actual request handling, so the document cannot drift away from behaviour. A hand-authored JSON file would go stale the first time a route's required scope changed.

### Path, and the path-insertion rule

For a resource identifier with no path component (`https://api.example.com`), the document lives at `https://api.example.com/.well-known/oauth-protected-resource`.

RFC 9728 §3.1 specifies **path insertion**, not suffixing, when the resource identifier has a path: for `https://api.example.com/v1`, the document is at `https://api.example.com/.well-known/oauth-protected-resource/v1` — the well-known segment goes between the host and the resource's path. This is the opposite of the intuitive `…/v1/.well-known/…` and is the single most common implementation error for this RFC. The route is registered as a prefix pattern so both shapes resolve, and a startup assertion checks that the path derived from `RESOURCE_JWT_AUDIENCE` matches a registered route — the same class of check ADR-0012 already runs for advertised endpoints.

### Fields

Derived from configuration and from the router's own middleware wiring:

| Field | Value | Source |
|---|---|---|
| `resource` | `RESOURCE_JWT_AUDIENCE` | **REQUIRED** by RFC 9728 §2. The same value `NewRouter` uses for `aud` validation — one source of truth, so "the token's audience" and "the resource's identifier" cannot disagree |
| `authorization_servers` | `[RESOURCE_JWT_ISSUER]` | Omitted entirely when unset, which is the HS256 standalone-dev fallback (`routes.go:45`) — a deployment with no issuer configured has no authorization server to name, and emitting an empty array would tell a client to look somewhere |
| `scopes_supported` | `["read", "write"]` | The distinct values passed to `RequireScopeMiddleware` across all routes |
| `bearer_methods_supported` | `["header"]` | RFC 6750 §2.1 only. The middleware reads `Authorization` and nothing else; form-encoded (§2.2) and URI-query (§2.3) are not accepted, and §2.3 is discouraged by RFC 6750 itself |
| `dpop_signing_alg_values_supported` | `["ES256", "RS256"]` | Matches `domain.SupportedDPoPSigningAlgs` on the auth-server side (ADR-0025), since a proof this service accepts must be one the AS would have bound |
| `dpop_bound_access_tokens_required` | `false` | DPoP is enforced per route, not service-wide (`RequireDPoPMiddleware` on `GET /resources/dpop-protected` only). `true` would assert it of every route and be wrong |
| `resource_name` | `"example-resource-service"` | Matches the existing `realm` value in every `WWW-Authenticate` header |
| `resource_documentation` | repo URL | Static, mirroring ADR-0012's `service_documentation` |

**Not emitted**, each for a stated reason rather than by omission:

- `jwks_uri` — RFC 9728's `jwks_uri` is for keys the *resource* uses to sign its own responses. This service signs nothing. `RESOURCE_JWT_JWKS_URL` (`config.go:74`) is the **authorization server's** key set, consumed for local RS256 validation; publishing it here would mislabel it and point clients at the wrong party's keys. This is the second-most-common error in RFC 9728 implementations.
- `resource_signing_alg_values_supported` — same reason; no signed responses.
- `tls_client_certificate_bound_access_tokens` — RFC 8705 mTLS is out of scope platform-wide (project `CLAUDE.md`). Absent is correct; `false` would also be true but asserts a considered position on a capability we have not implemented.
- `authorization_details_types_supported` — `auth-server` advertises `mcp_tool` and `resource` (ADR-0017), but **this service enforces none of them**. There is no RAR-aware middleware in `middleware.go`. Advertising types the resource does not check would tell an agent its `authorization_details` constrain something here, which would be false.
- `signed_metadata` — RFC 9728 §2 permits a JWT-signed variant. Deferred; it requires this service to hold a signing key it currently has no reason to have, and the document is served over TLS from the resource's own origin.
- `resource_policy_uri`, `resource_tos_uri` — no such documents exist, matching ADR-0012's treatment of `op_policy_uri`.

The `acr` capability — `RequireACRMiddleware("pwd")` on `GET /resources/sensitive` — has **no RFC 9728 field**. Authentication-context requirements are communicated per RFC 9470 (ADR-0024) through the challenge at request time, not through metadata. Worth recording so a future reader does not go looking for a field to put it in, or invent one.

### Linking the 401 to the document

RFC 9728 §5.1 adds a `resource_metadata` parameter to `WWW-Authenticate`:

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer realm="example-resource-service", error="invalid_token",
                  resource_metadata="https://api.example.com/.well-known/oauth-protected-resource"
```

This is the whole point of the ADR and the part a client actually uses: the 401 becomes self-describing, so an agent that gets rejected learns where to authenticate from the rejection itself rather than needing the metadata URL in advance.

Added to **every** `WWW-Authenticate` this service emits — all nine sites in `middleware.go` plus `dpop.go` — not only the `invalid_token` ones. A client that hits `insufficient_scope` needs the document at least as much, since `scopes_supported` is what tells it which scope to ask for next. The parameter is emitted only when the metadata URL is derivable (i.e. `RESOURCE_JWT_AUDIENCE` is set); in the standalone-dev fallback the headers stay exactly as they are today.

Rather than editing a string literal in nine places, the header is built by one helper taking the error code and optional scope — a small refactor of existing duplication, and the only way to keep the tenth call site from forgetting the parameter.

### Caching

```http
Content-Type: application/json
Cache-Control: public, max-age=3600
```

Matches ADR-0012's choice for authorization-server metadata and ADR-0008's for JWKS, for the same reason: static for the lifetime of a deployment, and the redeploy that changes a value is the event that invalidates the cache. The trade ADR-0012 recorded — up to an hour of staleness after a capability change, accepted for a slow-changing field set — applies identically.

### Validation at startup

Two of ADR-0012's three startup checks port directly; the third does not apply.

1. **`resource` is a well-formed absolute URI** — `https` in production, `http://localhost…` in dev, no fragment. Identical to the syntax rule ADR-0030 applies to `resource` indicators on the request side, which is not a coincidence: the value a client sends as `resource` is the value this document publishes, and they have to agree byte-for-byte for audience validation to work.
2. **`scopes_supported` matches the scopes the router actually enforces** — derived from the `RequireScopeMiddleware` wiring rather than from a hand-maintained list, so adding a route with a new scope cannot silently omit it. This is ADR-0012's "every advertised capability is implemented" check in its resource-server form, and it is the one that earns the generated-not-authored decision.
3. ADR-0012's "every advertised endpoint resolves to a registered route" has no analogue — the document advertises no endpoints, only an identifier and capabilities.

### Compile-time interface check

Following ADR-0005's convention for the metadata provider:

```go
var _ ports.ProtectedResourceMetadataProvider = (*ProtectedResourceMetadataProvider)(nil)
```

### What this does *not* do

No change to token validation. The middleware chain, the three-way auth-middleware selection (`routes.go:38-46`), and `aud`/`iss` checking are untouched. This ADR adds a document and a header parameter; it does not alter who gets in.

## Consequences

### Positive

- A client holding only this service's URL can bootstrap completely: hit any route, read the 401, fetch the document, find the authorization server, read *its* metadata (ADR-0012), and construct a correct token request. That chain is the "meet a service nobody registered with" scenario, and this is the only link currently missing from it.
- Pairs with ADR-0030 and is the reason to land them together: ADR-0030 lets a client *say* which resource a token is for, this ADR lets it *discover* what to say. Either alone is half a mechanism.
- Satisfies RFC 9728, a published RFC the MCP Authorization profile requires.
- Generated from the router's own middleware wiring, so the most likely drift — a route's required scope changes and the advertised scope list does not — is a startup failure rather than a client-side mystery.
- The `WWW-Authenticate` refactor removes nine copies of a hand-built header string that already drifted into four variants.
- Demonstrates a resource server correctly declining to advertise what it does not enforce (`authorization_details_types_supported`, `jwks_uri`), which is the more instructive half of a reference implementation.

### Negative

- Publishing `scopes_supported` and `resource` makes them a public contract. Narrowing either is thereafter a breaking change for every client that discovered them. Same trade ADR-0012 accepted, and the same answer: having to think before removing a capability is the discipline metadata buys.
- The document is a map of the service's protections — which scopes exist, which authorization server to attack, that DPoP is available but not required. It reveals nothing a legitimate client could not obtain by probing, and `GET /health` is already unauthenticated, but it does lower the cost of reconnaissance. The RFC's position, which this ADR accepts, is that discoverability is worth more than obscurity.
- `dpop_bound_access_tokens_required: false` is accurate service-wide but uninformative about the one route that does require DPoP. RFC 9728 has no per-route granularity, so a client cannot discover that `GET /resources/dpop-protected` is special — it finds out from the 401. An accepted limitation of the spec's resource-level granularity, not of this implementation.
- One document per protected resource means every future resource server in this platform needs its own endpoint. Correct per the RFC, but it is a per-service obligation rather than something `auth-server` can centralise, and the generation code will want extracting once there is a second resource server to serve it from.

## Alternatives Considered

- **Serve protected-resource metadata from `auth-server` alongside the ADR-0012 documents.** One service to change, one place to look. Rejected on ownership: the document's required `resource` field is the resource server's own identifier, and its `scopes_supported` must match that service's middleware. Generating it in `auth-server` means either a second source of truth for both (the drift ADR-0012 was explicitly written to prevent) or `auth-server` reaching into another module's routing table. It also does not survive a second resource server. The asymmetry with ADR-0012 is real and is a property of the RFC, not of this codebase.
- **Hand-author the JSON as a static file served from disk.** Rejected for exactly the reason ADR-0012 rejected it: the common failure is changing a route and forgetting the document, and generating from config makes that drift impossible rather than merely discouraged.
- **Add `resource_metadata` only to `error="invalid_token"` challenges.** Smaller diff. Rejected — `insufficient_scope` is the challenge where `scopes_supported` is most actionable, and a parameter present on some 401s and absent on others is worse for a client than consistent absence.
- **Emit `jwks_uri` from `RESOURCE_JWT_JWKS_URL`.** The config value is right there and the field name matches. Rejected, and recorded in Fields above because it is an easy mistake: RFC 9728's `jwks_uri` means keys the resource signs *with*, while that env var holds the authorization server's verification keys. Emitting it would point clients at the wrong party.
- **Advertise `authorization_details_types_supported: ["mcp_tool", "resource"]` to match `auth-server`.** Rejected — this service has no RAR-aware middleware, so the claim would be false in the direction that matters: an agent would believe its `authorization_details` constrain what happens here.
- **Implement `signed_metadata` (RFC 9728 §2) now.** Rejected for this phase — requires giving a resource server a signing key and a key-rotation story it has no other need for, to protect a document already served over TLS from its own origin. Revisit if a deployment ever serves this document from somewhere other than the resource itself.
- **Make the well-known route authenticated.** Rejected — self-defeating. The document exists to tell a client that has no token how to get one.

## References

- [RFC 9728 — OAuth 2.0 Protected Resource Metadata](https://datatracker.ietf.org/doc/html/rfc9728)
- [RFC 9728 §3.1 — Protected Resource Metadata Request (path insertion)](https://datatracker.ietf.org/doc/html/rfc9728#section-3.1)
- [RFC 9728 §5.1 — `WWW-Authenticate` `resource_metadata` parameter](https://datatracker.ietf.org/doc/html/rfc9728#section-5.1)
- [RFC 6750 §2.1 / §3.1 — Bearer token in the Authorization header; challenge syntax](https://datatracker.ietf.org/doc/html/rfc6750#section-3.1)
- [RFC 8725 §3.8 — Issuer validation](https://datatracker.ietf.org/doc/html/rfc8725#section-3.8)
- [ADR-0005 — Adapter Scalability Contract](0005-adapter-scalability-contract.md)
- [ADR-0008 — RS256/JWKS Token Signing](0008-rs256-jwks-token-signing.md)
- [ADR-0012 — Authorization Server Metadata (RFC 8414)](0012-authorization-server-metadata.md)
- [ADR-0017 — Rich Authorization Requests (RFC 9396)](0017-rich-authorization-requests-rfc-9396.md)
- [ADR-0024 — Step-Up Authentication Challenge (RFC 9470)](0024-step-up-authentication-challenge.md)
- [ADR-0025 — DPoP (RFC 9449)](0025-dpop-proof-of-possession.md)
- [ADR-0030 — Resource Indicators (RFC 8707)](0030-resource-indicators-rfc-8707.md)
