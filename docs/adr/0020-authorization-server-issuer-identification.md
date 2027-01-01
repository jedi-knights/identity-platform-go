# ADR-0020: Authorization Server Issuer Identification (RFC 9207)

**Status**: Accepted
**Date**: 2026-07-08

## Context

RFC 9207 exists to stop *mix-up attacks*: a client that talks to more than one authorization server can be tricked into sending an authorization code (or an error) issued by AS-1 back to AS-2, if it has no way to verify which AS actually produced the response it received. The defense is trivial — every authorization response carries an `iss` parameter naming the issuing AS, and the client rejects any response whose `iss` doesn't match the AS it thinks it's talking to.

This platform has exactly one issuer today, so a mix-up attack has no live target. The gap is worth closing anyway: it's near-zero cost, and it's the difference between "this reference implementation models the full RFC 6749 §4.1.2.1 response shape" and "it's missing one field a real deployment with multiple issuers would need on day one."

The authorization response is split across two services in this platform's architecture, and both halves are missing `iss`:

- **`redirectAuthorizeError`** (`services/auth-server/internal/adapters/inbound/http/handler.go:667-686`) — the direct-to-client 302 for parameter errors detected *before* the login-ui handoff (RFC 6749 §4.1.2.1's error response). No `iss`.
- **`issueCodeResponse`** (`handler.go:452-456`, populated by `mintAndRespond`) — the internal `auth-server` → `login-ui` handoff response. No `iss`.
- **`redeemAndRedirect`** (`services/login-ui/internal/adapters/inbound/http/handler.go:241-273`) — the actual success redirect the relying party receives, built from `issueCodeResponse`'s fields. No `iss`.

The value to echo already exists: `cfg.JWT.Issuer` (`services/auth-server/internal/config/config.go:128`) is the same string already used for every JWT's `iss` claim and for RFC 8414 metadata's `issuer` field (`container.go` lines ~371, ~568) — clients already have a way to learn the expected value via discovery.

## Decision

Add `iss=<cfg.JWT.Issuer>` to every authorization response — both the error path auth-server issues directly, and the success path login-ui issues after redeeming the code. No new config surface: the existing `cfg.JWT.Issuer` is the value.

### Wire format (RFC 9207 §2)

Success (unchanged shape, `iss` added):
```
GET https://client.example/callback?code=abc123&state=xyz&iss=https%3A%2F%2Fauth.example.com
```

Error (unchanged shape, `iss` added):
```
GET https://client.example/callback?error=invalid_scope&state=xyz&iss=https%3A%2F%2Fauth.example.com
```

### Where it gets threaded

| Component | Change |
|---|---|
| `auth-server`'s `AuthorizeConfig` (handler.go) | New `Issuer string` field |
| `auth-server`'s `authorizeConfigFor` (container.go) | Sets `Issuer: cfg.JWT.Issuer` |
| `auth-server`'s `redirectAuthorizeError` | New `issuer string` parameter; sets `q.Set("iss", issuer)` when non-empty |
| `auth-server`'s `issueCodeResponse` | New `Issuer string` field (`json:"iss,omitempty"`), populated by `mintAndRespond` from `h.authorize.Issuer` |
| `login-ui`'s `issueCodeResponseDTO` / `ports.IssueCodeResponse` | New `Issuer string` field, decoded from auth-server's response |
| `login-ui`'s `redeemAndRedirect` | Sets `q.Set("iss", resp.Issuer)` alongside `code`/`state` when non-empty |

`iss` is omitted (not sent as an empty string) if `cfg.JWT.Issuer` is unset — matching how every other optional response parameter on this endpoint already behaves (`state`'s `if state != ""` guard in both `redirectAuthorizeError` and `redeemAndRedirect`). In practice `cfg.JWT.Issuer` is always configured (it's required for JWT signing), so `iss` is present on every real response.

### Metadata

No new RFC 8414 field. `issuer` already exists in the discovery document (RFC 8414 §2, already implemented per ADR-0012) — that's the exact value a client compares the response's `iss` against. RFC 9207 only concerns the authorization *response*, not discovery.

## Consequences

### Positive

- Closes a real, named attack class (mix-up attacks, RFC 9207 §1) for zero ongoing cost — one query parameter, one config value already in hand.
- Future-proofs the platform for a multi-issuer deployment (e.g. per-tenant issuers) without a second migration later.
- Both authorization-response paths (the early-error redirect and the post-login success redirect) get the same treatment — no asymmetry where one path is "mix-up-attack safe" and the other isn't.

### Negative / Trade-offs

- Touches two services (`auth-server` and `login-ui`) for one feature — the smallest change that's still fully correct, since the actual client-visible success response is assembled in `login-ui`, not `auth-server`.
- One more field to keep in sync across the internal `issue-code` JSON contract. Low risk: the contract already has two services agreeing on `code`/`redirect_uri`/`state`; `iss` is a fourth field of the same shape.

## Alternatives Considered

- **Add `iss` only to the error-redirect path auth-server owns directly, skip the login-ui success path.** Rejected — RFC 9207 §2 requires `iss` on *every* authorization response, and the success response is the one a legitimate client actually needs to check on the happy path. Protecting only the error path leaves the attack live for exactly the response a real client cares about most.
- **Add a new dedicated `AUTH_ISSUER_ID` config var instead of reusing `cfg.JWT.Issuer`.** Rejected — `cfg.JWT.Issuer` is already the AS's identity everywhere else (JWT `iss` claim, RFC 8414 `issuer` field). A second config knob for the same concept invites drift between the two if an operator only updates one.

## Amendment — RFC 9207 iss sourced from OIDCIssuer, not JWT.Issuer

**Date**: 2026-12-20

The original "Decision" above threads `cfg.JWT.Issuer` into the authorization-response `iss`. That reasoning assumed `cfg.JWT.Issuer` was also the value served as the discovery document's `issuer` field — which was true when this ADR was written. ADR-0010 subsequently split the two: `cfg.JWT.OIDCIssuer` (a URL) now drives the OIDC discovery document's `issuer`, while `cfg.JWT.Issuer` (defaulting to the literal `"identity-platform"`) remained the token-claim `iss`.

That split made the original wiring silently spec-non-compliant. RFC 9207 §2 requires the response `iss` to equal the authorization server's issuer identifier defined in RFC 8414 §2 — i.e. the discovery document's `issuer` field, which a strict RFC-compliant client (`oauth4webapi`, used by Auth.js v5) reads from `/.well-known/openid-configuration`. With the current defaults, auth-server emitted `iss=identity-platform` (a non-URL string) while the OIDC discovery doc advertised `issuer=https://<OIDCIssuer>`. Any client validating per spec rejects the response with an `unexpected "iss" value` error.

The fix: `authorizeConfigFor` in `container.go` now sets `Issuer: cfg.JWT.OIDCIssuer` (not `cfg.JWT.Issuer`). The token-claim `iss` (JWT.Issuer) stays what it is; the two values are conceptually different and the platform already configures them separately.

### Wire format (corrected)

```
GET https://client.example/callback?code=abc123&state=xyz&iss=https%3A%2F%2Fissuer.example.com
```

The `iss` value is whatever the OIDC discovery document advertises as `issuer`.

### When OIDC is disabled

`cfg.JWT.OIDCIssuer` empty ⇒ OIDC mode is off, no OIDC discovery document is served, and the authorization response omits `iss` entirely (unchanged "omit-when-empty" behaviour, now driven by OIDCIssuer instead of JWT.Issuer). Operators running non-OIDC deployments who still want RFC 9207 protection should set `AUTH_JWT_OIDC_ISSUER` even if they do not emit ID tokens — the value is used only as the AS identifier in discovery and in the `iss` response parameter.

### Known adjacent issue — closed by the amendment below

The RFC 8414 `/.well-known/oauth-authorization-server` metadata document still sources its `issuer` field from `cfg.JWT.Issuer`, producing `"issuer": "identity-platform"` — a non-URL value that violates RFC 8414 §2's requirement that `issuer` be an `https://` URL. No current integration consumes that endpoint (every current client uses OIDC discovery), so this amendment does not touch it; a follow-up aligning the oauth-authorization-server document's `issuer` with `OIDCIssuer` closes that gap.

## Amendment — RFC 8414 issuer is an https URL

**Date**: 2027-01-01

Closes the adjacent issue recorded above. `MetadataBuilder.base()` sourced the OAuth document's `issuer` from `cfg.JWT.Issuer` directly; it now calls `MetadataBuilder.oauthIssuer()`, which resolves in this order:

1. **`OIDCIssuer`**, when set. A deployment serving both discovery documents advertises exactly one authorization-server identifier, and it is the same value the amendment above established as the RFC 9207 `iss`. RFC 9207 §2 defines the response `iss` *as* the RFC 8414 §2 identifier, so any disagreement between these two documents was the same defect in a second place.
2. **`PublicBaseURL`**, for a non-OIDC deployment. This is the origin the well-known path is served from, so RFC 8414 §3 resolution from the advertised issuer round-trips back to this server.
3. **`cfg.JWT.Issuer`**, only when neither is configured. Preserves the pre-amendment value rather than emitting an empty `issuer`; a deployment reaching this branch has no https identifier to advertise and is misconfigured for RFC 8414 regardless.

`cfg.JWT.Issuer` remains the token-claim `iss`, unchanged — the two values stay conceptually separate, exactly as the amendment above argued.

The builder does not validate that the resolved value is a well-formed https URL. Both candidate inputs are URLs by construction, and a malformed one is an operator configuration error that belongs in a startup check, not in a per-request metadata build.

**Why this was safe to change.** The original note's reasoning still held at the time of the fix: no integration consumes `/.well-known/oauth-authorization-server`. It stops holding the moment [ADR-0032](0032-client-id-metadata-documents.md) ships, because MCP's discovery order reads `client_id_metadata_document_supported` from that exact document to choose between CIMD and DCR — which is why this landed ahead of it rather than alongside it.

## References

- [RFC 9207 — OAuth 2.0 Authorization Server Issuer Identification](https://datatracker.ietf.org/doc/html/rfc9207)
- [RFC 6749 §4.1.2.1 — Authorization Response](https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.2.1)
- [ADR-0010 — OpenID Connect Core 1.0](0010-oidc-core.md)
- [ADR-0011 — Login-UI Service and the Login-Challenge Handoff](0011-login-ui-service.md)
- [ADR-0012 — Authorization Server Metadata](0012-authorization-server-metadata.md)
