# ADR-0030: Resource Indicators (RFC 8707) for Per-Request Audience Binding

**Status**: Accepted
**Date**: 2026-12-11

## Context

Tokens auth-server issues today are either (a) stamped with the
deployment-wide `AUTH_JWT_AUDIENCE` on every grant type, or (b) carry a
per-request `aud` set by the two grants that already had a reason to
(RFC 8693 token-exchange via the `audience` parameter, and the internal
`/internal/mint-session-token` endpoint for first-party apps like
cutline). Every other grant — including `client_credentials`, the one
machine-to-machine issuers depend on — leaves `token.Audience` empty
and inherits the deployment default.

For Phase 1 (one tenant, one audience), this was fine. Three
situations break the invariant:

1. **Second resource server joins the deployment.** `holocron-broker`
   is the first external resource server to verify tokens issued by
   `jk-auth-server` with a strict `aud` check (RFC 9068 §4). If
   `AUTH_JWT_AUDIENCE` is set globally to `holocron-broker`, every
   existing caller that verifies on a different `aud` breaks. If it
   stays unset, the broker rejects every token.
2. **Per-client audience config scales poorly.** Baking an `audience`
   field into `*domain.Client` and reading it back in
   `ClientCredentialsStrategy` ties the audience decision to the client
   row — the broker's human operators have to update the client
   registry whenever they rename the broker or carve a second
   resource server off it.
3. **Standards exist.** RFC 8707 defines the `resource` form parameter
   exactly for this case. Clients opt into a per-request audience by
   name; nothing changes for callers that omit it. OIDC relying
   parties, kubelogin, and most SDK generators already know the
   parameter.

The workaround we'd regret: setting `AUTH_JWT_AUDIENCE` globally for
the broker's sake. See issue #1 above.

## Decision

Implement RFC 8707 `resource` support on the token endpoint's
`client_credentials` path. The HTTP layer parses and validates;
`ClientCredentialsStrategy` stamps the validated list onto
`token.Audience`; the existing `RS256TokenGenerator` per-token
override turns that into the `aud` claim.

### Request shape (RFC 8707 §2)

`POST /oauth/token` with `Content-Type: application/x-www-form-urlencoded`:

| Parameter | Required | Notes |
|---|---|---|
| `grant_type` | yes | Must be `client_credentials` (this ADR). Other grants will extend later. |
| `client_id` / `client_secret` | yes | Per RFC 6749 §2.3.1. |
| `scope` | no | Unchanged from the existing grant. |
| `resource` | no | One or more absolute URIs identifying the target resource server(s). May repeat. |

Validation per RFC 8707 §2:

- Each value MUST be an absolute URI (has a scheme).
- Each value MUST NOT contain a fragment component (`#…`).
- Empty-string values are rejected to distinguish from the
  "parameter absent" case; the nil / absent case preserves the
  existing `AUTH_JWT_AUDIENCE` fallback.

Invalid input returns `400 Bad Request` with OAuth error code
`invalid_target` (RFC 8707 §2) rather than falling through to the
grant strategy — the request cannot succeed and failing in the HTTP
layer keeps the error shape consistent across every invalid-input
case.

### Semantics vs. RFC 8693 `audience`

`GrantRequest.Resource` is a new field, parallel to the existing
`GrantRequest.Audience`:

- `Audience` is RFC 8693's token-exchange `audience` form parameter —
  populated only for token-exchange, consumed only by
  `TokenExchangeStrategy`.
- `Resource` is RFC 8707's `resource` form parameter — populated for
  every request, consumed today by `ClientCredentialsStrategy`.

Keeping them separate avoids an ambiguous policy if a client ever
supplies both and preserves distinct error attribution.

### Mapping to the issued token

`ClientCredentialsStrategy.issueAccessToken` sets
`token.Audience = resource`. The `RS256TokenGenerator.Generate`
per-token override path then writes the `aud` claim. Nil / empty
preserves the generator's "fall back to the deployment-wide
`AUTH_JWT_AUDIENCE`" invariant exactly as before; no existing caller
that omits `resource` sees any behavior change.

### Scope restriction (deliberate non-decision)

RFC 8707 §3 allows an authorization server to restrict which
`resource` values a client may claim. This ADR explicitly does not
implement that gate. Reasons:

- The current client-registry schema has no `allowed_resources`
  field; adding it is a larger change that belongs in its own PR.
- The threat model Phase 1 operates under (3 customers, internal
  services, 6PN-only network) does not require it.

A follow-up ADR extending `*domain.Client` with `AllowedResources`
and gating in `ClientCredentialsStrategy.validateClient` can land
without touching the wire or any other grant.

### Grants left for follow-up

`authorization_code`, `refresh_token`, `device_code`, and the SAML /
JWT bearer flows all read `GrantRequest.Resource` automatically
because the HTTP parser populates it, but their strategies do not
consume it yet — their existing behavior is preserved. Extending
them is mechanical and will happen per-strategy when a concrete
caller needs it, driven by its own test.

## Consequences

**Positive**

- Holocron broker (and any future resource server) can be onboarded
  without changing any global config on `jk-auth-server`.
- Standards-compliant: clients, SDKs, and resource servers that
  already speak RFC 8707 integrate without special-casing.
- Composes cleanly with the deployment default — operators who
  want a blanket audience set `AUTH_JWT_AUDIENCE` and rely on the
  fallback; operators who want per-request audience use `resource`
  and the deployment default becomes a safety net.
- The validation surface is small and black-box testable.

**Negative**

- Clients may now claim arbitrary resource values until the §3
  restriction ADR lands. Mitigated by the Phase 1 network boundary
  (only trusted callers can reach the token endpoint) and the fact
  that the issued token still has to be *accepted* by a resource
  server whose JWKS verification + `aud` check scopes the blast
  radius to resource servers the operator actually runs.

**Rollback**

- Single feature flag is not needed. If the field causes problems,
  revert the HTTP parser (one commit) — clients that were sending
  `resource` will see it silently ignored, matching pre-ADR
  behavior.

## References

- RFC 8707 — Resource Indicators for OAuth 2.0
- RFC 9068 §2.2 / §4 — `aud` on JWT Profile for OAuth 2.0 access tokens
- ADR-0016 — token-exchange `audience` parameter
- ADR-0008 — RS256 + JWKS (prerequisite for `aud` validation by third-party resource servers)
