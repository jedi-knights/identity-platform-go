# ADR-0032: Client ID Metadata Documents

**Status**: Proposed
**Date**: 2026-12-02

## Context

[ADR-0030](0030-resource-indicators-rfc-8707.md) let a client say which resource a token is for. [ADR-0031](0031-protected-resource-metadata-rfc-9728.md) let it discover what to say. Both are about the *resource* side of a first meeting. The client side is still closed: to obtain a token from this platform at all, a client must first exist in `client-registry-service`.

Today there are exactly two ways that happens, and both require a round trip before any OAuth flow begins:

- `POST /clients` — the first-party admin endpoint, for operators.
- `POST /register` — RFC 7591 dynamic client registration ([ADR-0013](0013-dynamic-client-registration.md)), open by default, which mints a random `client_id` via `generateHex` (`client_service.go:393`).

For an agent that discovers an authorization server mid-task, DCR is the registration step it must complete before it can do anything — and it produces a credential the agent now has to store, per authorization server, forever. Every new AS means another registration, another `client_id`, another row. The MCP Authorization profile's response to that is to name **Client ID Metadata Documents** the preferred mechanism and to mark DCR *deprecated* as of protocol version `2026-07-28`. This platform shipped DCR in ADR-0013 and it is in production use; a draft spec declaring it deprecated is worth stating plainly rather than discovering later.

### What the mechanism is

`draft-ietf-oauth-client-id-metadata-document-03` (2 November 2026, Standards Track, WG document; Parecki & Smith) inverts registration. The `client_id` *is* an `https` URL the client controls. The authorization server fetches it, receives a JSON document of RFC 7591 client metadata, and treats that document as the registration. No registration call, no issued identifier, no per-AS state on the client.

The document's members are RFC 7591's own vocabulary (§4), which is why this composes with ADR-0013 rather than replacing its code: the validation and the domain type already exist. What changes is *where the metadata comes from*.

### What this platform already satisfies

More of the draft's requirements are already met here than not, which is the main argument for doing this now:

| Draft requirement | Already satisfied by |
|---|---|
| §7 — authorization response MUST carry `iss` | [ADR-0020](0020-authorization-server-issuer-identification.md), RFC 9207, on both the error-redirect and login-ui success paths |
| §4.2 — redirect URL registration required, exact match, loopback excepted | [ADR-0009](0009-authorization-code-pkce.md)'s exact-match rule and ADR-0011's `/oauth/authorize` validation |
| §5 — `private_key_jwt` via `jwks`/`jwks_uri` | [ADR-0023](0023-jwt-bearer-client-authentication.md), RS256-only, `jti` replay-protected |
| §5 — shared secrets MUST NOT be usable, RFC 7591's `client_secret_basic` default MUST NOT apply | `defaultAuthMethod` already returns `none` for an absent value (`registration.go:254-259`) — ADR-0013 deviated from RFC 7591 here on its own account; `domain.ClientType` already models public clients |
| §9.1 — generated `client_id`s SHOULD NOT start with `https://` | `generateHex` returns hex of CSPRNG bytes (`client_service.go:393`); collision with a URL-shaped identifier is structurally impossible |
| §4 — document members are RFC 7591 metadata | ADR-0013 already models and validates that field set |

The gap is not the OAuth semantics. It is **fetching a URL an unauthenticated stranger chose**, which this codebase currently does badly in one place and cannot do at all in another.

### The two defects this surfaces

Writing this ADR required looking at how the platform already handles a client-supplied URL. Both findings below are pre-existing and neither is hypothetical.

**1. The ADR-0023 `jwks_uri` fetcher has no SSRF protection whatsoever.**

`jwks.PerClientFetcher` takes a client's registered `jwks_uri` and fetches it (`fetcher.go:108-112`) using the container's shared `*http.Client` (`container.go:115-124`): a 5-second timeout and a cloned `http.DefaultTransport`. That means, concretely:

- **No scheme restriction.** `jwks_uri` is *not* in the registration-time validation loop at all. That loop covers `client_uri`, `logo_uri`, `tos_uri` and `policy_uri` (`registration.go:130-143`, repeated for updates at `:565-578`); `jwks_uri` is passed straight through to storage (`registration.go:188`). ADR-0023's own consequences note the missing *rate limit*, not this.
- **No address filtering.** Nothing prevents `http://169.254.169.254/latest/meta-data/`, `http://127.0.0.1:6379/`, or any RFC 6890 special-use address.
- **Redirects are followed.** `http.Client` with no `CheckRedirect` follows up to 10, so an allowlist applied to the first hop would be bypassed by the second.
- **No response size limit.** `json.NewDecoder(resp.Body).Decode` (`fetcher.go:120`) streams whatever the upstream sends.

This matters for *this* ADR because a Client ID Metadata Document may itself carry `jwks_uri` (§5), and the draft requires the same protections for "any URL inside it" (§10.7). Shipping CIMD on top of an unguarded fetcher would widen an existing hole from "a registered client can make us fetch anything" to "anyone who can reach `/oauth/authorize` can".

**2. `client_id` is concatenated into a URL path without escaping.**

`clientregistry.getClient` builds `a.baseURL+"/clients/"+clientID` (`client_authenticator.go:154`) against the route `GET /clients/{id}` (`routes.go:33`). For today's hex identifiers that is safe. A Client Identifier URL contains `:` and `/` and at minimum one path segment (§3), so `https://app.example.com/client` would not round-trip, and a crafted value could traverse to a different registry route. This must be fixed before any URL-shaped identifier can exist, independently of how CIMD is implemented.

### What the draft asks for that this platform has nowhere to put

Three of the draft's security considerations address a consent UI:

- §10.6 — the AS SHOULD display the `client_id` hostname to the user.
- §10.9 — if the AS displays `logo_uri`, it MUST prefetch the image, re-serve it from a trusted origin, and verify it is a valid image.
- §10.10 — client-asserted name and logo are spoofable and need not be displayed.

`login-ui` displays neither a client name nor a logo on any screen today, and the consent screen is a stated follow-up (`login-ui/.../handler.go:3`). There is no surface to attach these to. This is the same shape of limitation ADR-0024 and ADR-0025 recorded for `acr` and `cnf.jkt` — real mechanisms with no live consumer yet — and it should be recorded the same way rather than quietly skipped.

### One more thing worth recording about the draft

§8 says an authorization server publishing RFC 8414 metadata "MUST include the following property", while the IANA registration in §12.1 marks `client_id_metadata_document_supported` **OPTIONAL**. That is internally inconsistent in -03 and the intent is not stated. This ADR treats publishing it as required when the feature is on and omits it when off, which satisfies both readings.

## Decision

Implement Client ID Metadata Documents, **off by default**, resolved in `client-registry-service` behind the outbound ports `auth-server` already uses, and gated on first closing the SSRF gap above.

### Fix the two defects first — as prerequisites, not follow-ups

These ship **before** any CIMD code, in their own PRs, because both are live defects independent of this feature:

1. **A shared guarded HTTP fetcher for client-controlled URLs**, described under "Egress control" below, retrofitted onto `jwks.PerClientFetcher`. ADR-0023's fetcher gets the guard whether or not CIMD is ever enabled.
2. **`url.PathEscape` on the `client_id` path segment** in `clientregistry.getClient`, with a test pinning a URL-shaped identifier.

Landing CIMD on top of (1) unfixed would be the single worst outcome available here: it converts a registered-client-only SSRF into an unauthenticated one.

### Ownership: `client-registry-service` resolves, `auth-server` is unchanged

The fetch lives in `client-registry-service`, behind the existing `ports.ClientLookup` and `ports.ClientAuthenticator` contracts (`auth-server/internal/ports/outbound.go:20,34`). `auth-server` asks for a client by identifier exactly as it does now; whether that identifier was issued by DCR or is a URL to be fetched is the registry's business.

This follows ADR-0031's ownership argument in the other direction. There, the document describing a resource belonged to the resource. Here, the service that owns "how a client becomes known" — the one that already implements RFC 7591, already models the metadata, and already holds the validation helpers — owns one more way for a client to become known. The alternative, teaching `auth-server` to branch on identifier shape, is examined and rejected below.

Concretely this means **no change to any grant strategy**, to `GrantStrategyRegistry` dispatch, or to the token endpoint.

### Resolution and the cache

`client-registry-service` grows an inbound-facing resolution step and one new outbound port:

```go
// ports.ClientIdentifierDocumentFetcher fetches and validates a Client ID
// Metadata Document from a Client Identifier URL.
type ClientIdentifierDocumentFetcher interface {
    Fetch(ctx context.Context, clientIdentifierURL string) (*domain.OAuthClient, error)
}
```

A resolved document is held in a **bounded, TTL'd cache keyed by the Client Identifier URL, and is never written into `oauth_clients`.** This is deliberate and is the decision most likely to be questioned, so the reasons:

- **Storage is an unauthenticated write vector otherwise.** `oauth_clients.id` is `TEXT PRIMARY KEY` (`migrations/000001_create_oauth_clients.up.sql`), so a URL fits with no migration. That is exactly the problem — anyone who can reach `/oauth/authorize` could insert rows at will. A registration table is the wrong home for a value the platform never agreed to.
- **Provenance must stay distinguishable.** §10.13 and Appendix A warn that "CIMD Services" — developer-provisioned client IDs hosted by a third party — should not inherit the trust of a self-hosted document, and §10.5 says metadata changes may warrant revoking grants or re-prompting for consent. A CIMD client that is indistinguishable from an operator-registered one in storage makes both of those impossible to act on later.
- **Re-fetch is required anyway.** §6 says the AS SHOULD re-fetch periodically; a cache with a TTL is the mechanism, and a persisted row would be a second, staler source of truth.

Cache adapters follow the platform's existing two-adapter pattern ([ADR-0004](0004-in-memory-persistence-for-reference.md), [ADR-0005](0005-adapter-scalability-contract.md)) with the compile-time interface check, and **production requires the Redis adapter** under [ADR-0029](0029-reliable-horizontal-scalability-no-spofs.md) — otherwise N replicas each fetch the same document, multiplying outbound load on a third party by the replica count. The startup guard keys on `CLIENT_LOG_ENVIRONMENT=production` like every other durable-state requirement.

Caching rules from §6.2:

| Rule | Behaviour |
|---|---|
| Respect RFC 9111 `Cache-Control`; `Expires` need not be honoured | `Cache-Control` wins |
| Enforce a maximum effective duration | `CLIENT_CIMD_MAX_CACHE_TTL`, default 24h |
| Enforce a minimum when none is indicated | `CLIENT_CIMD_MIN_CACHE_TTL`, default 5m |
| MUST NOT cache error responses or malformed documents | Negative results are never cached |
| MAY rate-limit below what cache headers ask for | Per-URL floor, reusing the min-TTL value |

The draft gives no numbers for the max and min; these are this deployment's choice and are configurable.

### Egress control

This is the part that carries the risk, so it is specified rather than left to the implementation. One `cimdfetch` helper, used by both the CIMD fetcher and the retrofitted ADR-0023 JWKS fetcher:

**URL syntax (§3), checked before any network call** — `https` only; no userinfo; path present and not `/`; no single- or double-dot segments; no fragment; query discouraged and rejected here. Comparison is simple string comparison per RFC 3986 §6.2.1 and the AS **MUST NOT normalize** — so `https://example.com/client` and `https://example.com:443/client` are different clients, and the stored key is the byte string the caller sent.

**Address filtering (§10.7) enforced at dial time, not parse time.** Resolving the hostname during validation and then letting `net/http` resolve it again when it dials is a DNS-rebinding hole: the two lookups can return different answers. The guard is therefore a custom `DialContext` that inspects the *resolved* `netip.Addr` for every connection and refuses RFC 6890 special-use addresses — loopback, link-local (including `169.254.169.254`), private, unique-local, multicast, unspecified. The draft's development-only loopback exception is available behind the same `allowLocalhost` flag the registration validators already use (`registration.go:370-381`) and is refused outright in production.

**Redirects are not followed** — `CheckRedirect` returns `http.ErrUseLastResponse`, per §6's MUST NOT. A non-200 is an error, so a redirect is simply a failed fetch.

**Response size is capped at 5 KB** (§10.11's recommended maximum) with `io.LimitReader`, and exceeding it is an error rather than a truncated parse. This also fixes the unbounded `Decode` in the JWKS fetcher.

**Request shape** — `Accept: application/json` (§6, and §10.7.1's reflection-attack rationale); no cookies, no user information, no headers beyond what the fetch needs (§11.1, which notes fetch timing already leaks user activity).

**Identifier confusion (§10.1)** — a Client Identifier URL equal to this platform's own issuer, or to any configured authorization server or resource identifier, is rejected. With ADR-0030's `AUTH_RESOURCE_INDICATORS` and ADR-0031's resource identifiers both now explicit, that set is enumerable.

### Document validation

Beyond the syntax rules, on the fetched body:

- HTTP status **MUST** be 200 (§6). Anything else is an error.
- `client_id` **MUST** be present and **MUST** equal both the Client Identifier URL and the URL actually fetched, by simple string comparison (§4). This is the check that makes the mechanism safe: it is the document's assertion that it is the client it claims to be.
- `grant_types` and `response_types` are filtered to the intersection with what this platform supports; if either becomes empty, reject with `invalid_client` (§6).
- `client_secret`, `client_secret_expires_at`, any shared-secret `token_endpoint_auth_method`, and private key material are **forbidden** (§4.1). `jwks` and `jwks_uri` MUST NOT both be present.
- `token_endpoint_auth_methods_supported` is read first; `token_endpoint_auth_method` only as a fallback (§5, which marks it NOT RECOMMENDED). Absent both, the method is `none`, and a client that then authenticates anyway is rejected with `invalid_client`.
- RFC 7591's default of `client_secret_basic` **MUST NOT** be applied (§5). The registration path already agrees — `defaultAuthMethod` returns `none` for an absent value (`registration.go:254-259`), ADR-0013's deliberate deviation from RFC 7591. The hazard is elsewhere: `domain.OAuthClient.TokenEndpointAuthMethod` normalises *empty or unrecognised* values to `client_secret_basic` when reading records (`domain/client.go:57-62`), a compatibility rule for rows persisted before ADR-0013. A CIMD-derived client must never pass through that normalisation, or an absent method would silently become a shared-secret one — precisely the method §4.1 forbids these clients from having. Holding resolved documents outside `oauth_clients` keeps them off that path by construction.
- `private_key_jwt` routes to ADR-0023's existing validator, requiring `jwks` or `jwks_uri` in the document.
- Clients that are not using a redirect-based grant need no `redirect_uris` (§4.2).

### Failure handling (§6.1)

The draft distinguishes two failure classes and this is not a detail — it decides whether a client's existing grants survive a network blip:

| Class | Example | Behaviour |
|---|---|---|
| **Transient** | network error, timeout | Abort *this* request. Previously cached valid metadata is **not** discarded, and outstanding refresh tokens are **not** invalidated. At the token or PAR endpoint, HTTP 503 |
| **Terminal** | document retrieved but malformed, or `client_id` mismatch | `invalid_client`. A `client_id` mismatch **SHOULD** invalidate outstanding refresh tokens immediately |

On failure at `/oauth/authorize`, the AS **MUST NOT** redirect the user agent to the client, and SHOULD inform the user — which is the existing RFC 6749 §3.1.2.4 render-don't-redirect path ADR-0011 already implements for a bad `client_id`.

### Configuration and metadata

| Env var | Default | Effect |
|---|---|---|
| `CLIENT_CIMD_ENABLED` | `false` | Master switch. Off means a URL-shaped `client_id` is just an unknown client, exactly as today |
| `CLIENT_CIMD_MAX_CACHE_TTL` | `24h` | §6.2 maximum effective cache duration |
| `CLIENT_CIMD_MIN_CACHE_TTL` | `5m` | §6.2 minimum, and the per-URL fetch rate floor |
| `CLIENT_CIMD_MAX_DOCUMENT_BYTES` | `5120` | §10.11 cap |

Off by default because this is the only feature in the platform that makes an outbound request to an address chosen by an unauthenticated caller. An operator should opt into that, and ADR-0013's DCR remains fully available and unchanged for deployments that do not.

`auth-server`'s RFC 8414 document gains `client_id_metadata_document_supported` (§8, IANA §12.1) as a pointer-bool, matching the existing convention for `request_parameter_supported` and friends (`domain/metadata.go:70-72`) — emitted as `true` when enabled, omitted when not, rather than advertised as `false`. MCP's discovery order consults this parameter to decide between CIMD and DCR, so publishing it accurately is what makes the choice work.

### Explicitly out of scope

Each deferred for a reason, not by omission:

- **`software_statement`** (§4.3). The draft permits it as a document member; verifying one needs a trust anchor and issuer policy this platform has no source for. ADR-0013 does not accept-and-ignore it — it **rejects** the field outright with `invalid_software_statement` (`registration.go:96-100`, and `:520-524` for updates). A document carrying `software_statement` is rejected the same way, for the same reason: silently ignoring an assertion a client believes is being checked is worse than refusing it.
- **`logo_uri` prefetch, re-serving and image validation** (§10.9), and **displaying the `client_id` hostname** (§10.6). Nothing in `login-ui` renders client identity today. When the consent screen lands, §10.6, §10.9 and §10.10 are its requirements, not this ADR's — and `logo_uri` must not be rendered from the client's origin before §10.9 is implemented.
- **CIMD Services trust tiering** (§10.13, Appendix A). Distinguishing a self-hosted document from a developer-provisioned one needs a policy input that does not exist. The cache keeps provenance distinguishable so this remains possible later.
- **Host allowlists and domain-trust heuristics** (§10.8). Optional in the draft. The address filter is the security control; an allowlist is a trust policy, and this platform has no basis to populate one.
- **Grant revocation on metadata change** (§10.5, §10.5.1). The draft says the AS *may* revoke or re-prompt when metadata — particularly keys — changes. Detecting a change requires comparing against what a grant was issued under, which requires recording it per grant. Noted as the natural successor to this ADR.
- **`/oauth/authorize` consent re-prompting scoped to (Client Identifier URL, resource)** (§10.12). There is no persisted prior-authorization record to scope; every `authorization_code` redemption re-authenticates from scratch (ADR-0024). The requirement binds if that ever changes.

## Consequences

### Positive

- Completes the "meet a service nobody registered with" chain in both directions. ADR-0031 lets a client discover a resource; ADR-0030 lets it name one; this lets it present an identity without a prior registration call. An agent can now go from a bare URL to a correct token request with no out-of-band step.
- **Forces the ADR-0023 SSRF gap closed.** This is arguably the larger win. The unguarded `jwks_uri` fetch is live today, reachable by any registered client, and no ADR had noticed it. CIMD made it impossible to ignore.
- Removes per-AS client state from the client side. A client with one hosted document works against every AS that supports the draft, and rotating its keys is a document edit rather than N re-registrations.
- Reuses, rather than duplicates, ADR-0013's metadata vocabulary and ADR-0023's key-pair authentication. The new code is a fetcher, a validator, and a cache — not a second client model.
- Keeps `auth-server` unchanged, so the mechanism cannot regress grant handling.
- Aligns with MCP's stated preference order, which this platform exists to demonstrate.

### Negative

- **It is an outbound fetch to an attacker-chosen address, on an unauthenticated path.** No amount of guarding makes that free. The address filter, redirect refusal, size cap and dial-time check reduce it to a residual: outbound requests to arbitrary public hosts, triggerable by anyone who can reach `/oauth/authorize`. That residual is real, is the reason for the default-off switch, and is why the rate floor exists.
- **Fetch latency lands inside the authorization request.** A slow client-controlled host makes `/oauth/authorize` slow, bounded only by the HTTP timeout. The cache amortises repeat visits; a cold first visit pays in full.
- **Writing against a draft.** `-03` expires 6 May 2027 and the working group has already changed normative requirements between revisions: `-00` had no 200-OK rule, no `Accept` header, no re-fetch guidance, no root-path prohibition, and made special-use IP blocking a SHOULD rather than a MUST. A `-04` can move this again. The version implemented is pinned in code and in `CLAUDE.md` so the divergence is visible when it happens.
- **Two ways to become a client.** Exactly the outcome a reference implementation should be reluctant about. The honest defence is that they are not alternatives for the same caller — DCR issues a credential the client stores, CIMD requires the client to host a document — and that MCP has already deprecated one of them. If CIMD proves sufficient, ADR-0013's `/register` becomes the deprecation candidate, and the metadata parameter makes it discoverable which a deployment supports.
- `client_id` becomes a URL in logs, audit events ([ADR-0018](0018-agent-audit-event-schema.md)) and billing records ([ADR-0019](0019-usage-accounting-and-billing.md)), where it has always been an opaque hex token. Field widths and any log parsing that assumed the old shape need checking.
- The no-normalization rule means `https://example.com/client` and `https://example.com:443/client` are two clients with two grant sets. Correct per §3, and surprising to anyone who has not read it.

### Neutral

- `oauth_clients` needs no migration; `id TEXT PRIMARY KEY` already accommodates a URL. That is why the decision not to store CIMD clients there is a choice rather than a constraint.

## Alternatives Considered

- **Resolve URL `client_id`s in `auth-server` instead of `client-registry-service`.** The draft addresses "the authorization server", and `auth-server` is the service that reads `client_id` off the request. Rejected: `auth-server` reaches client metadata only through `ports.ClientLookup` / `ports.ClientAuthenticator`, and teaching it to branch on identifier shape would put a second client-resolution path beside the port — the service would both delegate client lookup *and* perform it. It would also duplicate validation that already lives in the registry, and would place the egress guard in a different module from the ADR-0023 fetcher that needs the same guard. The registry resolving it keeps one answer to "how does a client become known".
- **Persist resolved documents as ordinary registered clients.** Simplest possible implementation — resolve once, write a row, everything downstream works unchanged. Rejected on three counts: it makes `oauth_clients` writable by an unauthenticated caller; it erases the provenance §10.13 and §10.5 require to remain actionable; and it creates a second, staler source of truth against §6's re-fetch requirement.
- **Ship CIMD first and fix the `jwks_uri` SSRF afterwards.** Tempting, since the gap predates this ADR and CIMD is the interesting work. Rejected outright: CIMD converts that gap from "a registered client can make us fetch an arbitrary URL" into "anyone can", and the CIMD document's own `jwks_uri` flows into the same fetcher. The ordering is the security property.
- **Validate the hostname's resolved address at parse time rather than at dial time.** Much easier — one `net.LookupIP` in the validator. Rejected: the connection re-resolves, so a DNS answer that passes validation and a different one at dial time is a rebinding bypass of the entire address filter. The dial-time check is the only version that holds. Recording this because the easy version looks correct.
- **Implement an allowlist of permitted client-ID hosts instead of an address filter.** Rejected: an allowlist is a trust policy with nothing to populate it here, and it defeats the mechanism's purpose — a client the operator already knows about can simply register. §10.8 keeps allowlists optional for good reason.
- **Enable it by default, consistent with ADR-0013's open-by-default DCR.** Rejected: DCR's open default accepts a *request*; this accepts a request *and makes an outbound connection on its behalf*. Those are different risk classes and should not share a default.
- **Deprecate `/register` in this ADR, following MCP.** Rejected as premature. DCR works, is shipped, is tested, and is the only mechanism for a client that cannot host a document. Deprecating a working surface on the strength of a draft spec and an off-by-default replacement would be exactly the feature churn a reference implementation should model *not* doing. Revisit once CIMD has been enabled somewhere.
- **Wait for the draft to reach RFC.** The most defensible conservative choice, and genuinely arguable. Rejected because the platform's purpose is to demonstrate the current shape of agent-facing OAuth, MCP already requires `-03`, and the default-off switch bounds the cost of being wrong. The expiry date and revision are recorded so the bet is explicit rather than forgotten.

## References

- [draft-ietf-oauth-client-id-metadata-document-03](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/) — OAuth Client ID Metadata Document (2 November 2026; expires 6 May 2027)
- [RFC 7591 — Dynamic Client Registration](https://datatracker.ietf.org/doc/html/rfc7591) — the metadata vocabulary this draft reuses
- [RFC 7523 §2.2 — JWT client authentication](https://datatracker.ietf.org/doc/html/rfc7523#section-2.2)
- [RFC 6890 — Special-Purpose IP Address Registries](https://datatracker.ietf.org/doc/html/rfc6890) — the address set §10.7 requires blocking
- [RFC 9111 — HTTP Caching](https://datatracker.ietf.org/doc/html/rfc9111)
- [RFC 9700 — Best Current Practice for OAuth 2.0 Security](https://datatracker.ietf.org/doc/html/rfc9700) — §4.1.3 redirect registration, cited by §4.2
- [RFC 3986 §6.2.1 — Simple String Comparison](https://datatracker.ietf.org/doc/html/rfc3986#section-6.2.1)
- [OWASP — Server Side Request Forgery Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)
- [MCP Authorization specification](https://modelcontextprotocol.io/specification/draft/basic/authorization) — names CIMD preferred; deprecates DCR as of `2026-07-28`
- [ADR-0004 — In-Memory Persistence for Reference](0004-in-memory-persistence-for-reference.md)
- [ADR-0005 — Adapter Scalability Contract](0005-adapter-scalability-contract.md)
- [ADR-0009 — Authorization Code + PKCE](0009-authorization-code-pkce.md)
- [ADR-0011 — Login UI Service](0011-login-ui-service.md)
- [ADR-0012 — Authorization Server Metadata (RFC 8414)](0012-authorization-server-metadata.md)
- [ADR-0013 — Dynamic Client Registration (RFC 7591)](0013-dynamic-client-registration.md)
- [ADR-0020 — Authorization Server Issuer Identification (RFC 9207)](0020-authorization-server-issuer-identification.md)
- [ADR-0023 — JWT-Bearer Client Authentication (RFC 7521/7523)](0023-jwt-bearer-client-authentication.md)
- [ADR-0029 — Reliable Horizontal Scalability without SPOFs](0029-reliable-horizontal-scalability-no-spofs.md)
- [ADR-0030 — Resource Indicators (RFC 8707)](0030-resource-indicators-rfc-8707.md)
- [ADR-0031 — Protected Resource Metadata (RFC 9728)](0031-protected-resource-metadata-rfc-9728.md)
