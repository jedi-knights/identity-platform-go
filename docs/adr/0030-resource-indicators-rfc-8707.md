# ADR-0030: Resource Indicators (RFC 8707)

**Status**: Proposed
**Date**: 2026-12-02

## Context

Every token this platform issues is audience-restricted to one deployment-wide value. `AUTH_JWT_AUDIENCE` (`config.go:143`) is read once at startup, stamped onto `domain.Token.Audience`, and emitted as `aud` by `RS256TokenGenerator.Generate` (`rs256_token.go:58-61`). The generator's own doc comment states the invariant it was built around:

> The generator was built around the "one deployment, one audience" invariant of the original grant types (client_credentials, authorization_code, refresh_token, device_code, token_exchange, saml_bearer) — all of which mint for the same resource server named by `AUTH_JWT_AUDIENCE`.

That invariant has already been broken once. `session_token_service` (ADR-era: `POST /internal/mint-session-token`) mints per-app audiences against the same signing key, which is why `Generate` now honours a non-empty `token.Audience` as an override — the change in commit #286. So the *emission* path for a per-request audience exists and is tested. What does not exist is any way for a **client** to ask for one.

The gap, concretely:

- **There is no `resource` request parameter anywhere.** `parseGrantRequest` (`handler.go:246`) reads `grant_type`, `scope`, `code`, `code_verifier`, `redirect_uri`, `refresh_token`, the five RFC 8693 fields, `authorization_details`, `device_code`, the two RFC 7523 assertion fields, and `assertion`. It does not read `resource`. Neither does `/oauth/authorize`, nor `POST /oauth/par`.
- **`audience` is not a substitute.** `parseExchangeAudience` (`handler.go:369`) does read a multi-valued `audience` form parameter, but it is RFC 8693 §2.1's parameter, consumed only by the token-exchange strategy, and it is **entirely unvalidated** — `token_exchange_strategy.go:152` assigns `Audience: req.Audience` straight onto the issued token. A token-exchange caller can name any audience it likes and the server will mint it. RFC 8693 §2.1 requires `invalid_target` for an audience the server won't honour; we never return it.
- **`domain.Client` has no notion of which resources a client may target** (`client.go:35-60`: `Scopes`, `RedirectURIs`, `GrantTypes`, `JWKSURI`, `TrustedIssuerCert`). Scope is the only capability axis.

Why this matters more for agents than for a classic web app, and why it surfaced now: an agent discovers at runtime which services it needs, and ends up holding several tokens at once. With one deployment-wide `aud`, every token this platform mints is accepted by every resource server that trusts this issuer. That is the confused-deputy setup in its purest form — an agent talked into calling the wrong endpoint presents a credential that *works there*. RFC 8707 is the structural defence: the client names the API a token is for, the server audience-restricts to it, and a token minted for one resource is inert at another. It is the parameter that makes `RequireScopeMiddleware`-style local validation in `example-resource-service` (which already checks `aud`, see `routes.go`'s `audience` argument) mean something beyond "issued by us."

RFC 8707 is a published Proposed Standard (February 2020). It is also load-bearing for the MCP Authorization profile, which names resource indicators alongside protected resource metadata and issuer validation as required pieces — and `authorization_details` already carries an `mcp_tool` type here (ADR-0017), so this platform has already declared an interest in that profile.

**One spec fact worth recording, because it shapes the decision below:** RFC 8707 registers **no authorization-server metadata parameter**. There is no `resource_indicators_supported` field in RFC 8414 or the IANA OAuth Authorization Server Metadata registry. A client cannot discover support by reading `/.well-known/oauth-authorization-server`; it finds out by sending the parameter and seeing whether it gets `invalid_target`. RFC 8707 also defines no *response* parameter telling a client which resources a token actually ended up scoped to — that gap is the subject of `draft-skokan-oauth-resource-response`, which would update RFC 8707.

## Decision

Implement `resource` as an **optional, additive request parameter** on `/oauth/authorize`, `/oauth/par`, and `/oauth/token`. A request that omits it behaves exactly as it does today: the token gets `AUTH_JWT_AUDIENCE`. RFC 8707 §2 explicitly permits this — "the authorization server MAY process the request with no specific resource or by using a predefined default resource value" — so the deployment-wide audience becomes, in spec terms, the predefined default rather than the only possibility.

This mirrors ADR-0025's optional-per-request posture for DPoP and ADR-0021's additive posture for PAR: no existing acceptance scenario changes behaviour.

### Parameter syntax and validation (domain layer)

`domain.ResourceIndicator` with a package-level `ParseResourceIndicators(values []string) ([]string, error)`, enforcing RFC 8707 §2's syntax rules exactly:

- Each value MUST be an **absolute URI** (RFC 3986 §4.3) — scheme present, parseable by `url.Parse`.
- Each value MUST NOT contain a **fragment** component. RFC 8707 §2 is explicit about this; it is the same rule `validateRedirectURI` already applies in `client-registry-service` (`registration.go:317`), so the codebase has a precedent for the check and its error shape.
- A query component is permitted (§2 allows it, while noting it SHOULD generally be avoided).
- The parameter MAY appear multiple times. This is the `parseExchangeAudience` shape exactly — read `r.Form["resource"]`, preserve order, de-duplicate.

Deliberately **not** enforced: that the URI matches the resource server's own identifier byte-for-byte, or that it is `https`. §2 recommends but does not require the former, and the dev fallback (ADR-0004) runs resource servers on `http://localhost`, the same reason `validateRedirectURI` carries an `allowLocalhost` flag.

Syntax failure returns `invalid_target` (RFC 8707 §2, reusing RFC 8693 §2.2.2's error code) with HTTP 400 — a new constant alongside the existing OAuth error codes in the auth-server handler, registered the same way `unsupported_token_type` and `invalid_authorization_details` already are.

### What a resource is validated *against*

A server-wide allow-list: `AUTH_RESOURCE_INDICATORS` (comma-separated absolute URIs), read at startup into `config.JWT` alongside `Audience`. A `resource` value not on the list is rejected with `invalid_target`. When the variable is **unset**, the allow-list is `[AUTH_JWT_AUDIENCE]` — so a deployment that configures nothing gets a server which accepts a `resource` naming its one known resource server and rejects everything else, rather than one that accepts anything.

**Scope cut, stated explicitly: validation is server-wide, not per-client.** RFC 8707 §2 permits an authorization server to restrict which resources a *given client* may target, and that is the stronger control — it is what turns resource indicators from "tokens are correctly labelled" into "this agent can only ever reach these three APIs." Implementing it means a new `Resources []string` field on `domain.Client`, a matching RFC 7591 registration field and validation in `client-registry-service` (`registration.go`), a migration for the postgres client store, and a decision about what an empty list means for the hundreds of clients registered before the field existed. That is a second ADR's worth of surface, and it is strictly additive on top of this one — the allow-list check becomes an intersection rather than a membership test. Deferred, and named here so the follow-up has a shape: *per-client resource restriction*.

The practical consequence of the cut: this ADR delivers audience-correctness (a token says which API it is for, and a resource server validating `aud` will reject it elsewhere) but not capability-restriction (any client may target any resource the deployment knows about). Audience-correctness is the half that closes the confused-deputy hole, because the defence lives in the resource server's `aud` check, not in the authorization server's willingness to mint.

### Carrying the resource from `/oauth/authorize` to `/oauth/token`

RFC 8707 §2 requires that when `resource` is present at the authorization endpoint, the resulting access token be restricted to it — which means the value has to survive the authorization-code round trip. Two existing fields show exactly how:

- `domain.AuthorizationCode.Resources []string` — the direct analogue of `AuthorizationDetails` on the same struct (`authorization_code.go:37-43`), which is already "captured at `/oauth/authorize` and carried atomically with the code." The code record is the repo's established place for everything the authorize request bound (`RedirectURI`, `Scopes`, `CodeChallenge`, `Nonce`), and `Consume`'s atomicity contract covers the new field for free.
- `domain.PushedAuthorizationRequest.Resource string` — raw, unparsed, matching that struct's stated design: "Fields mirror `authorizeRequest`'s raw form values exactly" so that one pipeline turns strings into a validated request regardless of transport (`pushed_authorization_request.go:15-28`). Because PAR already round-trips `authorization_details` as a raw string, `resource` needs no new mechanism. Note the multi-valued case: the PAR record holds the values joined, and the shared parse path re-splits — PAR's existing fields are all single strings and widening the struct to a `[]string` for one field would break the "mirror the raw form values" property.

At token-endpoint exchange, the authorization-code strategy intersects the `resource` values presented at `/oauth/token` (if any) with those bound to the code, exactly as scope narrowing already works. A token-endpoint `resource` not among the code's is `invalid_target`. Omitting it at the token endpoint inherits the code's full set.

### The refresh-token and token-exchange paths

- **`refresh_token`**: RFC 8707 §2 explicitly contemplates a refresh request naming a *subset* of the originally authorized resources, or a different one within the original grant. The refresh strategy already narrows scope the same way; `resource` narrows alongside it, against the set recorded on the original grant.
- **`token_exchange`**: this is where the ADR fixes something rather than only adding to it. RFC 8693 §2.1 defines `resource` and `audience` as two ways to name the same thing, and requires `invalid_target` for a target the server will not honour. Today `req.Audience` flows unvalidated to `token.Audience` (`token_exchange_strategy.go:152`). Both parameters are now validated against the same allow-list, and an unhonourable target returns `invalid_target` rather than a token. **This is a behaviour change to an existing endpoint** — a token-exchange caller that today gets a token with an arbitrary `aud` will, after this change, get a 400 unless that audience is configured. That is the correct behaviour and it is the one place in this ADR where "purely additive" does not hold; it needs calling out in the release notes.

### Where it plugs in

`resource` is **grant-agnostic** in the same sense DPoP is (ADR-0025): parse and syntax-validate once in `parseGrantRequest`, carry the result on `domain.GrantRequest.Resources []string`, and let each strategy decide what to do with it — the same path `AuthorizationDetails` and `DPoPJKT` already take across that boundary. Allow-list validation happens in the application layer, where the configured list lives, not in the HTTP handler.

The emission side needs **no change at all**: `rs256_token.go:58-61` already prefers a non-empty `token.Audience` over the deployment default. Each strategy sets `token.Audience` from the resolved resources and the existing generator does the rest. This is the part of the work commit #286 already paid for.

### Metadata

**Nothing is advertised.** As recorded in Context, RFC 8707 registers no authorization-server metadata parameter, and inventing a `resource_indicators_supported` field would put a non-standard key in a document whose whole value is that clients can parse it without documentation (ADR-0012). Clients discover support by sending the parameter. A resource server announces *its own* identifier — the value a client should put in `resource` — via protected resource metadata, which is ADR-0031.

### Introspection

`domain.IntrospectResponse` already carries `Audience []string` as `aud` (`token.go:204`), per RFC 7662 §2.2. A resource-restricted token therefore already surfaces its restriction through introspection with no change, and `example-resource-service`'s introspection path already receives it.

### Compile-time interface check

No new port or adapter — no new `var _` assertion. The one new repository-shaped concern (persisting `Resources` on the authorization code) extends an existing interface whose memory and Redis adapters already carry their ADR-0005 assertions.

## Consequences

### Positive

- A token minted for one API is inert at another, which is the structural half of the confused-deputy defence. `example-resource-service` already validates `aud`; this is what finally makes that check discriminating rather than a restatement of "we issued it."
- Zero change to the token-generation path. The per-token audience override and its tests already exist (#286), so this ADR is request parsing, validation, and persistence — not cryptography.
- Backward compatible on five of six grants by construction: no `resource` parameter, no behaviour change, with `AUTH_JWT_AUDIENCE` serving as RFC 8707 §2's explicitly-permitted predefined default.
- Closes a real unvalidated-input hole on token exchange that predates this ADR and would not otherwise have had an owner.
- Unblocks the MCP Authorization profile, which requires resource indicators; pairs with ADR-0031 to cover two of the three pieces that profile names (the third, client ID metadata documents, remains open).

### Negative

- **Token exchange gets stricter.** Any caller relying on today's unvalidated `audience` will break unless the deployment lists the audience in `AUTH_RESOURCE_INDICATORS`. Stated above; needs release notes. The alternative — grandfathering the unvalidated path — would mean shipping a spec-compliant parameter next to a non-compliant one that bypasses it.
- **No per-client restriction** (stated scope cut). Any client may target any configured resource. This platform therefore demonstrates correct audience labelling, not least-privilege resource access, and the ADR should not be cited as the latter.
- The allow-list is a flat server-wide config value, so adding a resource server to the deployment means an env-var change and a restart on `auth-server`. Consistent with how `AUTH_JWT_AUDIENCE` and `AUTH_REGISTRATION_ENDPOINT` already work, but it does mean the authorization server has to learn about a resource server before any client can name it — which is precisely the manual step the agent scenarios want to delete. Per-client registration (the deferred follow-up) is also the fix for this.
- PAR stores `resource` as a joined string rather than a slice, to preserve that struct's raw-form-value property. A resource URI containing the join delimiter would corrupt — mitigated by the absolute-URI-no-fragment syntax check running before storage, and by choosing a delimiter illegal in a URI.
- Clients get no response parameter telling them which resources a token actually covers; they must infer it from what they asked for. That is RFC 8707's own gap, not this implementation's, and `draft-skokan-oauth-resource-response` is the work in progress — worth tracking, not worth pre-implementing a non-standard field for.

## Alternatives Considered

- **Treat RFC 8693's `audience` as the resource parameter and skip RFC 8707.** Rejected. `audience` is defined only for token exchange; the authorization-code and client-credentials flows that carry most of this platform's traffic have no such parameter, and RFC 8707's `resource` is what the MCP profile, PAR, and the authorization endpoint all expect. Overloading `audience` across all six grants would be inventing a dialect.
- **Per-client resource registration now, instead of a server-wide allow-list.** Rejected for this ADR, not on the merits — it is the stronger control and the natural successor. It requires a new RFC 7591 registration field, `client-registry-service` validation, a postgres migration, and a back-compat rule for existing clients. Bundling it would roughly triple the diff and couple a parameter-parsing change to a schema change. Named above as the follow-up.
- **Make `resource` mandatory.** Rejected, same reasoning ADR-0025 applied to DPoP: RFC 8707 §2 leaves it to deployment policy, every existing acceptance scenario and client integration would break, and there is no forcing function here comparable to PKCE's (ADR-0009). A deployment that wants it mandatory can get there later via config without a spec argument.
- **Validate `resource` only at the token endpoint, not at `/oauth/authorize`.** Simpler — no new field on `AuthorizationCode`, no PAR change. Rejected because RFC 8707 §2 requires an authorization-endpoint `resource` to constrain the resulting token, and because the consent surface is the one place a human could in principle be shown which API is being authorized. Accepting the parameter at `/oauth/authorize` and silently ignoring it is worse than not accepting it.
- **Advertise a `resource_indicators_supported: true` metadata field.** Rejected — no such parameter is registered (confirmed against the RFC and the IANA registry). ADR-0012's premise is that the metadata document is machine-parseable without documentation; a locally-invented key undermines that for every client that validates against the registry.
- **Add the `resource` response parameter from `draft-skokan-oauth-resource-response` now.** Rejected — individual draft, not adopted, and emitting a response field that may change shape is worse for clients than omitting it. Revisit if it reaches WG adoption.

## References

- [RFC 8707 — Resource Indicators for OAuth 2.0](https://datatracker.ietf.org/doc/html/rfc8707)
- [RFC 8693 §2.1 — Token Exchange Request (`resource`, `audience`)](https://datatracker.ietf.org/doc/html/rfc8693#section-2.1)
- [RFC 8693 §2.2.2 — `invalid_target` error](https://datatracker.ietf.org/doc/html/rfc8693#section-2.2.2)
- [RFC 9068 §2.2 — JWT access token `aud`](https://datatracker.ietf.org/doc/html/rfc9068#section-2.2)
- [RFC 3986 §4.3 — Absolute URI](https://datatracker.ietf.org/doc/html/rfc3986#section-4.3)
- [draft-skokan-oauth-resource-response — Resource response parameter (updates RFC 8707)](https://datatracker.ietf.org/doc/draft-skokan-oauth-resource-response/)
- [ADR-0009 — Authorization Code + PKCE](0009-authorization-code-pkce.md)
- [ADR-0012 — Authorization Server Metadata (RFC 8414)](0012-authorization-server-metadata.md)
- [ADR-0016 — Token Exchange (RFC 8693)](0016-token-exchange-rfc-8693.md)
- [ADR-0017 — Rich Authorization Requests (RFC 9396)](0017-rich-authorization-requests-rfc-9396.md)
- [ADR-0021 — Pushed Authorization Requests (RFC 9126)](0021-pushed-authorization-requests.md)
- [ADR-0025 — DPoP (RFC 9449)](0025-dpop-proof-of-possession.md)
- [ADR-0031 — Protected Resource Metadata (RFC 9728)](0031-protected-resource-metadata-rfc-9728.md)
