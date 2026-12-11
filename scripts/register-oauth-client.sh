#!/usr/bin/env bash
# Register an OAuth 2.0 client on the Fly-deployed jk-client-registry-service
# by POSTing to its 6PN-private admin endpoint over a local fly proxy.
#
# The admin endpoint (POST /clients, routes.go line 29) has no auth
# middleware — the 6PN boundary is the auth boundary. The registry runs
# an in-memory store in the current Fly deployment (ADR-0004, Phase 1),
# so this registration is lost on redeploy; save the returned secret
# somewhere durable and re-register after each redeploy until the
# service is promoted to the Postgres backend.
#
# Usage:
#   scripts/register-oauth-client.sh <name> <resource-uri> <scope>[,<scope>...]
#
# Example — register the holocron-broker client:
#   scripts/register-oauth-client.sh \
#     "Holocron Broker" \
#     "https://holocron-broker.fly.internal" \
#     "produce:events,consume:orders"
#
# On success prints CLIENT_ID / CLIENT_SECRET on stdout (pipeable into a
# secrets store) and operator guidance on stderr.
#
# Requires: fly CLI authenticated against the jedi-knights org, jq, curl.

set -euo pipefail

name="${1:?missing <name> arg (e.g. 'Holocron Broker')}"
resource_uri="${2:?missing <resource-uri> arg (absolute URI, no fragment, per RFC 8707 §2)}"
scopes_csv="${3:?missing <scope-csv> arg (e.g. 'produce:events,consume:orders')}"

app="jk-client-registry-service"
port="8082"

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

# Convert the CSV scope list into a JSON array.
scopes_json=$(printf '%s' "$scopes_csv" | jq -R 'split(",")')

payload=$(cat <<EOF
{
  "name": "$name",
  "client_type": "confidential",
  "actor_type": "service",
  "scopes": $scopes_json,
  "redirect_uris": [],
  "grant_types": ["client_credentials"]
}
EOF
)

# Start a local proxy to the private 6PN service. Trap ensures the
# proxy dies with the script.
echo "Starting fly proxy ${port}:${port} to ${app}..." >&2
fly proxy "${port}:${port}" -a "$app" >/dev/null 2>&1 &
proxy_pid=$!
trap 'kill "$proxy_pid" 2>/dev/null || true' EXIT

# Wait up to 10s for the proxy to accept connections; /health is a
# cheap, always-on probe.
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

# stdout — pipeable.
echo "CLIENT_ID=${client_id}"
echo "CLIENT_SECRET=${client_secret}"

# stderr — operator guidance.
cat >&2 <<EOF

Registered client "${name}" (client_id ${client_id}).

The token-issuing deployment stamps iss="identity-platform" (from
AUTH_JWT_ISSUER on jk-auth-server). RFC 8707's resource parameter
becomes the token's aud claim per ADR-0030.

Resource-server (holocron) side — set these when you deploy jk-holocron:
  fly secrets set \\
    HOLOCRON_AUTH_JWKS_URL="https://jk-auth-server.fly.dev/.well-known/jwks.json" \\
    HOLOCRON_AUTH_EXPECTED_ISSUER="identity-platform" \\
    HOLOCRON_AUTH_EXPECTED_AUDIENCE="${resource_uri}" \\
    -a jk-holocron

If jk-holocron lives in the same Fly org, the JWKS URL can use 6PN:
  http://jk-auth-server.internal:8080/.well-known/jwks.json

Client side (whoever fetches tokens for the broker) — stash the secret,
then fetch a token like:
  curl -s -X POST https://jk-auth-server.fly.dev/oauth/token \\
    -d grant_type=client_credentials \\
    -d client_id=${client_id} \\
    --data-urlencode "client_secret=\$BROKER_OAUTH_SECRET" \\
    --data-urlencode "resource=${resource_uri}" \\
    --data-urlencode "scope=${scopes_csv//,/ }"

NON-DURABILITY: jk-client-registry-service runs an in-memory store
(ADR-0004, Phase 1). This registration will be lost the next time that
app redeploys. Store CLIENT_SECRET somewhere durable and re-run this
script after any redeploy until the registry is promoted to Postgres.
EOF
