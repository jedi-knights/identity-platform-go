#!/usr/bin/env bash
# Register an OAuth 2.0 client on the Fly-deployed jk-client-registry-service
# by POSTing to its 6PN-private admin endpoint over a local fly proxy.
#
# The admin endpoint (POST /clients, routes.go line 29) has no auth
# middleware — the 6PN boundary is the auth boundary. The registry is
# Postgres-backed (ADR-0004; CLIENT_LOG_ENVIRONMENT = "production" in
# fly.client-registry-service.toml), so registrations persist across
# redeploys. Save the returned CLIENT_SECRET somewhere durable — you
# cannot read it back from the server.
#
# Usage:
#   scripts/register-oauth-client.sh \
#     --name <name> \
#     --resource <resource-uri> \
#     --scopes <scope>[,<scope>...] \
#     [--grant-types <type>[,<type>...]] \
#     [--redirect-uris <uri>[,<uri>...]]
#
# Positional-arg shorthand (backwards-compatible with earlier callers):
#   scripts/register-oauth-client.sh <name> <resource-uri> <scopes-csv>
#
# Defaults:
#   --grant-types    client_credentials
#   --redirect-uris  (empty)
#
# Examples:
#
#   # Machine-to-machine client (default grant type):
#   scripts/register-oauth-client.sh \
#     --name "Holocron Broker" \
#     --resource "https://jk-holocron.internal" \
#     --scopes "produce:events,consume:orders"
#
#   # Authorization-code client for a sign-in flow. The redirect URI
#   # must match the public origin the user's browser is on when the
#   # authorization server bounces back — same origin where /auth/login
#   # set the state cookie. For holocron-ui that is jedi-knights.tech
#   # (served via jk-api-gateway proxy), NOT jk-api-gateway.fly.dev
#   # directly, or the state cookie will not accompany the callback and
#   # /auth/callback 302s to /?auth_error=state_cookie_missing.
#   scripts/register-oauth-client.sh \
#     --name "Holocron UI (sign-in)" \
#     --resource "https://jk-holocron.internal" \
#     --scopes "admin:*,openid" \
#     --grant-types "authorization_code" \
#     --redirect-uris "https://jedi-knights.tech/holocron/auth/callback"
#
# On success prints CLIENT_ID / CLIENT_SECRET on stdout (pipeable into a
# secrets store) and operator guidance on stderr.
#
# Requires: fly CLI authenticated against the jedi-knights org, jq, curl.

set -euo pipefail

name=""
resource_uri=""
scopes_csv=""
grant_types_csv="client_credentials"
redirect_uris_csv=""

# ---- argument parsing -----------------------------------------------
# Accept both --long=value and --long value shapes, plus a
# three-positional shorthand for the historical call sites.

positional=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --name)             name="$2"; shift 2 ;;
    --name=*)           name="${1#*=}"; shift ;;
    --resource)         resource_uri="$2"; shift 2 ;;
    --resource=*)       resource_uri="${1#*=}"; shift ;;
    --scopes)           scopes_csv="$2"; shift 2 ;;
    --scopes=*)         scopes_csv="${1#*=}"; shift ;;
    --grant-types)      grant_types_csv="$2"; shift 2 ;;
    --grant-types=*)    grant_types_csv="${1#*=}"; shift ;;
    --redirect-uris)    redirect_uris_csv="$2"; shift 2 ;;
    --redirect-uris=*)  redirect_uris_csv="${1#*=}"; shift ;;
    --help|-h)
      sed -n '2,/^set -euo/p' "$0" | sed '$d'
      exit 0 ;;
    --*)
      echo "error: unknown flag: $1" >&2
      exit 2 ;;
    *)
      positional+=("$1"); shift ;;
  esac
done

# Positional shorthand: name, resource, scopes — populate only fields
# the caller hasn't already set via a flag.
if [[ ${#positional[@]} -ge 1 && -z "$name" ]]; then
  name="${positional[0]}"
fi
if [[ ${#positional[@]} -ge 2 && -z "$resource_uri" ]]; then
  resource_uri="${positional[1]}"
fi
if [[ ${#positional[@]} -ge 3 && -z "$scopes_csv" ]]; then
  scopes_csv="${positional[2]}"
fi

: "${name:?missing --name (e.g. 'Holocron Broker')}"
: "${resource_uri:?missing --resource (absolute URI, no fragment, per RFC 8707 §2)}"
: "${scopes_csv:?missing --scopes (e.g. 'produce:events,consume:orders')}"

app="jk-client-registry-service"
port="8082"

# ---- input validation -----------------------------------------------

# Guard against the fragment-on-resource-URI gotcha early — the caller
# will see the same rejection from auth-server at token-exchange time,
# but failing here saves a round trip through Fly.
if [[ "$resource_uri" == *"#"* ]]; then
  echo "error: resource URI must not contain a fragment (RFC 8707 §2): $resource_uri" >&2
  exit 2
fi
if [[ "$resource_uri" != *"://"* ]]; then
  echo "error: resource URI must be absolute (include a scheme): $resource_uri" >&2
  exit 2
fi

# RFC 6749 §3.1.2 — redirect_uri must be absolute and must not contain a
# fragment. Same guards as the resource URI; this is the public attack
# surface for authorization-code flows and the same shape of error.
if [[ -n "$redirect_uris_csv" ]]; then
  IFS=',' read -r -a redirect_uris_arr <<<"$redirect_uris_csv"
  for uri in "${redirect_uris_arr[@]}"; do
    if [[ "$uri" != *"://"* ]]; then
      echo "error: redirect URI must be absolute (include a scheme): $uri" >&2
      exit 2
    fi
    if [[ "$uri" == *"#"* ]]; then
      echo "error: redirect URI must not contain a fragment (RFC 6749 §3.1.2): $uri" >&2
      exit 2
    fi
  done
fi

# ---- payload construction -------------------------------------------

scopes_json=$(printf '%s' "$scopes_csv" | jq -R 'split(",")')
grant_types_json=$(printf '%s' "$grant_types_csv" | jq -R 'split(",")')
if [[ -n "$redirect_uris_csv" ]]; then
  redirect_uris_json=$(printf '%s' "$redirect_uris_csv" | jq -R 'split(",")')
else
  redirect_uris_json="[]"
fi

payload=$(cat <<EOF
{
  "name": "$name",
  "client_type": "confidential",
  "actor_type": "service",
  "scopes": $scopes_json,
  "redirect_uris": $redirect_uris_json,
  "grant_types": $grant_types_json
}
EOF
)

# ---- fly proxy + POST -----------------------------------------------

echo "Starting fly proxy ${port}:${port} to ${app}..." >&2
fly proxy "${port}:${port}" -a "$app" >/dev/null 2>&1 &
proxy_pid=$!
trap 'kill "$proxy_pid" 2>/dev/null || true' EXIT

for _ in {1..20}; do
  if curl -s --max-time 1 "http://localhost:${port}/health" >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done

if ! curl -s --max-time 1 "http://localhost:${port}/health" >/dev/null 2>&1; then
  echo "error: fly proxy never opened localhost:${port}; is fly CLI authenticated?" >&2
  exit 3
fi

response=$(curl -sS -X POST \
  -H "Content-Type: application/json" \
  -d "$payload" \
  "http://localhost:${port}/clients")

client_id=$(printf '%s' "$response" | jq -r '.client_id // empty')
client_secret=$(printf '%s' "$response" | jq -r '.client_secret // empty')

if [[ -z "$client_id" || -z "$client_secret" ]]; then
  echo "error: registration failed; response body:" >&2
  printf '%s\n' "$response" >&2
  exit 4
fi

echo "CLIENT_ID=${client_id}"
echo "CLIENT_SECRET=${client_secret}"

cat >&2 <<EOF

Registered client "${name}" (client_id ${client_id}).
  grant_types:   ${grant_types_csv}
  scopes:        ${scopes_csv}
  redirect_uris: ${redirect_uris_csv:-(none)}

The token-issuing deployment stamps iss="identity-platform" (from
AUTH_JWT_ISSUER on jk-auth-server). RFC 8707's resource parameter
becomes the token's aud claim per ADR-0030.

The registry is Postgres-backed, so this registration persists across
jk-client-registry-service redeploys. CLIENT_SECRET is only returned
once — the server cannot show it again. Stash it somewhere durable
(1Password, Fly secrets) before closing this terminal.
EOF
