#!/usr/bin/env bash
# Integration test: brings up a local headscale (>= 0.30) and headscale-sts,
# with an OAuth client, exchanges
# an OIDC token for a preauth key through the sts, registers a tailscale node
# (userspace networking) with the minted key, and verifies that the node is
# registered and tagged in headscale. Then logs the node in again through
# workload identity federation (`tailscale up --client-id --audience`), with
# a login server that sends the Tailscale API paths of headscale-sts to it
# (integration/proxy), as the reverse proxy in front of headscale does.
#
# Required environment:
#   REPOSITORY  expected value of the token's repository claim
# and a GitHub Actions style token endpoint (ACTIONS_ID_TOKEN_REQUEST_URL and
# ACTIONS_ID_TOKEN_REQUEST_TOKEN, set by the runner when the job has
# `id-token: write`; outside GitHub Actions, point them at
# integration/fakeissuer). Tokens are requested after headscale-sts has
# started since it rejects tokens issued earlier (or within 5 seconds
# after).
#
# Optional environment:
#   ISSUER     token issuer (default: the GitHub Actions issuer)
#   AUDIENCE   audience to require/request (default: https://headscale-sts.invalid/sts)
#   HEADSCALE, HEADSCALE_STS, PROXY, TAILSCALE, TAILSCALED  binary paths
set -euo pipefail

ISSUER=${ISSUER:-https://token.actions.githubusercontent.com}
AUDIENCE=${AUDIENCE:-https://headscale-sts.invalid/sts}
REPOSITORY=${REPOSITORY:?set REPOSITORY to the expected token repository claim}
HEADSCALE=${HEADSCALE:-headscale}
HEADSCALE_STS=${HEADSCALE_STS:-./headscale-sts}
PROXY=${PROXY:-./integration-proxy}
TAILSCALE=${TAILSCALE:-tailscale}
TAILSCALED=${TAILSCALED:-tailscaled}

TAG=tag:integration-test
HS_URL=http://127.0.0.1:18080
STS_URL=http://127.0.0.1:18470
PROXY_URL=http://127.0.0.1:18081
CLIENT_ID=integration-test

DIR=$(mktemp -d)
HS_PID="" STS_PID="" PROXY_PID="" TS_PID=""

cleanup() {
    status=$?
    [[ -n "$TS_PID" ]] && sudo kill "$TS_PID" 2> /dev/null || true
    [[ -n "$PROXY_PID" ]] && kill "$PROXY_PID" 2> /dev/null || true
    [[ -n "$STS_PID" ]] && kill "$STS_PID" 2> /dev/null || true
    [[ -n "$HS_PID" ]] && kill "$HS_PID" 2> /dev/null || true
    if [[ $status -ne 0 ]]; then
        for log in headscale sts proxy tailscaled; do
            echo "=== $log log ==="
            cat "$DIR/$log.log" 2> /dev/null || true
        done
    fi
}
trap cleanup EXIT

say() { printf '\n=== %s\n' "$*"; }
fail() {
    echo "FAIL: $*" >&2
    exit 1
}

wait_for() {
    for _ in $(seq 1 60); do
        if curl -fsS -o /dev/null "$1" 2> /dev/null; then return 0; fi
        sleep 0.5
    done
    fail "timeout waiting for $1"
}

expect_status() {
    local expected=$1 method=$2 url=$3 got
    shift 3
    got=$(curl -s -o /dev/null -w '%{http_code}' -X "$method" "$url" "$@")
    [[ "$got" == "$expected" ]] || fail "$method $url: got HTTP $got, want $expected"
}

say "starting headscale"
cat > "$DIR/policy.json" << EOF
{
  "tagOwners": {"$TAG": []},
  "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]
}
EOF
cat > "$DIR/headscale.yaml" << EOF
server_url: $HS_URL
listen_addr: 127.0.0.1:18080
metrics_listen_addr: 127.0.0.1:19090
noise:
  private_key_path: $DIR/noise_private.key
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
database:
  type: sqlite
  sqlite:
    path: $DIR/db.sqlite
derp:
  server:
    enabled: true
    region_id: 999
    region_code: local
    region_name: Local
    stun_listen_addr: 127.0.0.1:13478
    private_key_path: $DIR/derp_private.key
  urls: []
  paths: []
dns:
  magic_dns: false
  override_local_dns: false
unix_socket: $DIR/headscale.sock
policy:
  mode: file
  path: $DIR/policy.json
EOF
"$HEADSCALE" -c "$DIR/headscale.yaml" serve > "$DIR/headscale.log" 2>&1 &
HS_PID=$!
wait_for "$HS_URL/health"

say "creating a headscale OAuth client"
"$HEADSCALE" -c "$DIR/headscale.yaml" api oauth-clients create auth_keys --tags "$TAG" > "$DIR/client-secret"

say "starting headscale-sts"
cat > "$DIR/sts.yaml" << EOF
listen: "127.0.0.1:18470"
headscale:
  url: "$HS_URL"
  client_secret_file: "$DIR/client-secret"
trusts:
  - issuer: $ISSUER
    audience: $AUDIENCE
    client_id: $CLIENT_ID
    rules:
      - match:
          repository: $REPOSITORY
        tags: [$TAG]
EOF
"$HEADSCALE_STS" --config "$DIR/sts.yaml" > "$DIR/sts.log" 2>&1 &
STS_PID=$!
wait_for "$STS_URL/sts/healthz"

"$PROXY" -listen "${PROXY_URL#http://}" -headscale "$HS_URL" -sts "$STS_URL" > "$DIR/proxy.log" 2>&1 &
PROXY_PID=$!
wait_for "$PROXY_URL/health"

say "requests without a valid token are rejected"
expect_status 405 GET "$STS_URL/sts/authkey"
expect_status 401 POST "$STS_URL/sts/authkey"
expect_status 401 POST "$STS_URL/sts/authkey" -H "Authorization: Bearer garbage"

# Tokens issued in the first 5 seconds after startup are rejected (allowing
# for issuer clock skew); wait it out.
sleep 6
say "obtaining OIDC token"
: "${ACTIONS_ID_TOKEN_REQUEST_URL:?not running in GitHub Actions; see integration/fakeissuer}"
oidc_token() {
    curl -sf -H "Authorization: bearer ${ACTIONS_ID_TOKEN_REQUEST_TOKEN:-}" \
        -G --data-urlencode "audience=$1" "$ACTIONS_ID_TOKEN_REQUEST_URL" | jq -r .value
}
TOKEN=$(oidc_token "$AUDIENCE")
TOKEN_WRONG_AUDIENCE=$(oidc_token "$AUDIENCE-wrong")
[[ -n "$TOKEN" && "$TOKEN" != "null" ]] || fail "could not obtain an OIDC token"

say "a token with the wrong audience is rejected"
expect_status 401 POST "$STS_URL/sts/authkey" -H "Authorization: Bearer $TOKEN_WRONG_AUDIENCE"

say "minting a preauth key"
KEY=$(curl -sfS -X POST "$STS_URL/sts/authkey" -H "Authorization: Bearer $TOKEN")
[[ -n "$KEY" ]] || fail "empty preauth key"

say "the token cannot be used again"
expect_status 401 POST "$STS_URL/sts/authkey" -H "Authorization: Bearer $TOKEN"

say "registering a node with the minted key"
mkdir -p "$DIR/ts-state"
sudo "$TAILSCALED" --tun=userspace-networking --socket="$DIR/tailscaled.sock" \
    --statedir="$DIR/ts-state" --port=41642 > "$DIR/tailscaled.log" 2>&1 &
TS_PID=$!
for _ in $(seq 1 60); do
    [[ -S "$DIR/tailscaled.sock" ]] && break
    sleep 0.5
done
sudo "$TAILSCALE" --socket="$DIR/tailscaled.sock" up --login-server="$HS_URL" \
    --auth-key="$KEY" --hostname=integration-node --timeout=60s

say "verifying that the node is registered and tagged"
NODES=$("$HEADSCALE" -c "$DIR/headscale.yaml" nodes list --output json)
echo "$NODES" | grep -q "integration-node" || fail "node not registered: $NODES"
echo "$NODES" | grep -q "$TAG" || fail "node not tagged: $NODES"

say "workload identity federation: unknown client IDs and used tokens are refused"
expect_status 401 POST "$PROXY_URL/api/v2/oauth/token-exchange" \
    --data-urlencode client_id=unknown --data-urlencode "jwt=$(oidc_token "$AUDIENCE")"
expect_status 400 POST "$PROXY_URL/api/v2/oauth/token-exchange" \
    --data-urlencode "client_id=$CLIENT_ID" --data-urlencode "jwt=$TOKEN"
expect_status 401 POST "$PROXY_URL/api/v2/tailnet/-/keys" -u garbage:

say "logging in again with workload identity federation"
sudo "$TAILSCALE" --socket="$DIR/tailscaled.sock" logout
# The client fetches the ID token for --audience itself, from the GitHub
# Actions token endpoint in its environment.
sudo env ACTIONS_ID_TOKEN_REQUEST_URL="$ACTIONS_ID_TOKEN_REQUEST_URL" \
    ACTIONS_ID_TOKEN_REQUEST_TOKEN="${ACTIONS_ID_TOKEN_REQUEST_TOKEN:-unused}" \
    "$TAILSCALE" --socket="$DIR/tailscaled.sock" up --reset --login-server="$PROXY_URL" \
    --client-id="$CLIENT_ID" --audience="$AUDIENCE" --advertise-tags="$TAG" \
    --hostname=federated-node --timeout=60s

say "verifying that the node is registered and tagged"
NODES=$("$HEADSCALE" -c "$DIR/headscale.yaml" nodes list --output json)
echo "$NODES" | grep -q "federated-node" || fail "node not registered: $NODES"
echo "$NODES" | grep -q "$TAG" || fail "node not tagged: $NODES"
grep -q "exchanged token" "$DIR/sts.log" || fail "headscale-sts did not exchange a token"

say "PASS"
