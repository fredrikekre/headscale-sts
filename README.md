# headscale-sts

A small security token service (STS) that federates workload identities into
[headscale](https://github.com/juanfont/headscale) preauth keys.

A workload that already holds an OIDC token from its platform (GitHub
Actions, Buildkite, GitLab, Kubernetes, ...) presents it to this service;
the token is verified against configured trusted issuers and claim rules,
and a freshly minted preauth key (by default single-use, ephemeral, 5 minute
expiry, tagged) is returned. No long-lived credential needs to be stored
with the workload platform.

```
GitHub Actions              headscale-sts                headscale
      │  POST /sts/authkey        │                          │
      │  (Bearer: OIDC token)     │                          │
      ├─────────────────────────► │                          │
      │                          verify                      │
      │                 iss/aud/exp/signature,               │
      │                match claims against rules            │
      │                           │                          │
      │                           │  POST /api/v1/preauthkey │
      │                           ├────────────────────────► │
      │                           │ ◄──────── preauth key ───┤
      │ ◄────── preauth key ──────┤                          │
```

See also [headscale#3303](https://github.com/juanfont/headscale/issues/3303)
which proposes native workload identity federation support; if that lands
this service becomes unnecessary.

## API

`POST /sts/authkey` (also served at `/authkey` for prefix-stripping proxies)
with the OIDC token as a bearer token:

```
Authorization: Bearer <oidc-token>
```

Responses:

- `200` with the preauth key as a `text/plain` body
- `401` if the token is missing, fails verification, or is rejected as a
  replay (see below)
- `403` if the token is valid but no rule matches its claims
- `502` if the headscale key request fails

Each token mints at most one key: its `jti` is remembered until the token
expires, and a second request with the same token is rejected. Tokens must
therefore carry `jti`, `iat` and `exp` claims (GitHub Actions tokens do). The
set of used tokens is kept in memory, so tokens issued before the service
started are rejected too. To allow for issuer clocks running up to 5 seconds
ahead, this extends to tokens issued in the first 5 seconds after startup,
and tokens issued more than 5 seconds in the future are rejected. Since the
set is per process, run a single instance of the service per headscale
server: separate instances would each accept the same token once.
A token that hits a 403 is not used up and can be retried. Once minting is
attempted, the token is consumed even on a 502: headscale may have created
the key before the response was lost. Request a fresh token after a 502.

`GET /sts/healthz` (also `/healthz`) returns `200 ok`.

## Configuration

See [config.example.yaml](config.example.yaml). Verification is fully
generic OIDC (discovery, JWKS, `iss`/`aud`/`exp`/signature via
[go-oidc](https://github.com/coreos/go-oidc)); platforms differ only in
which claims to pin in `match`:

| Platform | Typical claims to pin |
| --- | --- |
| GitHub Actions | `repository_id`, `job_workflow_ref`, `ref` |
| Buildkite | `organization_slug`, `pipeline_slug` |
| GitLab | `project_id`, `ref` |
| Kubernetes | `sub` (`system:serviceaccount:<ns>:<name>`) |

Trusts and their rules are evaluated in configuration order; the first matching
rule from a trust that verifies the token wins. A verified token with no matching
rule receives 403, even if verification against other trusts fails.

Pin immutable identifiers rather than names where the platform has them:
after a repository or project is renamed or deleted, its name can be taken
by someone else. On GitHub, also pin the workflow with `job_workflow_ref`
(`<owner>/<repo>/.github/workflows/<file>@<ref>`): `ref: refs/heads/main`
alone matches every workflow that runs on `main`, including ones triggered
by `pull_request_target`, `workflow_run` or `issue_comment`, which are
commonly used to run pull request code. Any job whose claims match a rule
can mint a key; the audience does not restrict this, since a job with
`id-token: write` can request a token for any audience. Optionally pin
`event_name` (e.g. `push`) too.

Only scalar claims can be matched (arrays and objects never match);
numeric claims are compared exactly as written in the token. Note
that on GitHub the `sub` format is repo-customizable; prefer explicit claims
like `repository_id` and `job_workflow_ref`.

Issuer and headscale URLs, the issuers' signing key (JWKS) URLs and any
redirects must use https, except for loopback addresses such as a local
headscale.

The headscale API key is read from a file (`api_key_file`) or an environment
variable (`api_key_env`). It cannot be stored in the config file itself
(the `api_key` option was removed), so that the key, which grants full
admin access to headscale, does not end up wherever config files get
copied.

Rules must mint tagged keys (`tags` is required): tagged keys are not tied
to a headscale user, and the tag is what ACL policies key on. Requires
headscale >= 0.29 (preauth keys must be tagged or user-owned; this service
only creates tagged keys).

## Workload usage (GitHub Actions)

```yaml
permissions:
  id-token: write

steps:
  - name: Mint tailnet key via OIDC
    id: mint
    run: |
      OIDC=$(curl -sf -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
        "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=https://headscale.example.org/sts" | jq -r .value)
      KEY=$(curl -sf -X POST https://headscale.example.org/sts/authkey \
        -H "Authorization: Bearer $OIDC")
      echo "::add-mask::$KEY"
      echo "authkey=$KEY" >> "$GITHUB_OUTPUT"

  - uses: tailscale/github-action@<pinned>
    with:
      authkey: ${{ steps.mint.outputs.authkey }}
      args: --login-server=https://headscale.example.org
```

## Deployment

Run on the headscale host so that headscale-sts reaches headscale over
localhost and the API key never leaves the machine. Note that headscale
serves its API (`/api/v1/...`) on the same listener as the control
protocol that clients connect to, so the reverse proxy in front of
headscale must block it, as in the example below, for the API, and so the
key, to be usable only from the host itself.

The [Makefile](Makefile) deploys everything (privileged commands run with
sudo unless make is invoked as root):

```sh
make install VERSION=v0.3.0
```

which, via individual file targets:

- downloads the release binary for the host architecture, verifies it
  against `SHA256SUMS` and, if the [GitHub CLI](https://cli.github.com/) is
  installed and logged in, verifies its build provenance attestation for
  the requested release tag with `gh attestation verify`, right before
  installing it, also if it was downloaded by an earlier run (otherwise it
  warns; `ATTESTATION=require` makes
  this check mandatory, `ATTESTATION=skip` skips it, which is needed for
  releases up to v0.2.0), then installs it as
  `/usr/local/bin/headscale-sts`
- installs [headscale-sts.service](headscale-sts.service) (a hardened unit:
  `DynamicUser`, with the config and the API key passed via
  `LoadCredential=`, exposed to the service under `$CREDENTIALS_DIRECTORY`
  which the example config refers to)
- installs a locally created (gitignored) `config.yaml` — start from
  [config.example.yaml](config.example.yaml) — as
  `/etc/headscale-sts/config.yaml` (0600), re-installing it whenever the
  local file changes
- generates the headscale API key with
  `headscale apikeys create --expiration 3650d` into
  `/etc/headscale-sts/apikey` (0600) if missing (the key is printed once at
  creation and stored hashed by headscale, so it can never be re-read later)
- enables and starts the service

The apikey target never overwrites an existing file, so `make install` is
safe to re-run (e.g. to upgrade the binary with a new `VERSION=`, or to push
a config change; follow with `make restart`).

The API key grants full admin access to headscale. To rotate it, replace
the key and then expire the old one, which otherwise stays valid in
headscale until it expires on its own:

```sh
sudo headscale apikeys list     # note the prefix of the key in use
sudo rm /etc/headscale-sts/apikey && make install restart
# check that keys can be minted, then:
sudo headscale apikeys expire --prefix <old prefix>
```

Rotate (and expire the old key) right away if the key may have leaked. The
default expiration is long; to rotate regularly, create keys with a shorter
one, e.g. `make install APIKEY_EXPIRATION=90d`. If the key expires (or is
expired with `headscale apikeys expire`) without a replacement,
headscale-sts starts responding 502 and the same rotation fixes it — the
key is read at service startup only.

Front the service with the existing reverse proxy, e.g. (nginx):

```nginx
# in the http block: allow bursts from a CI fleet, but bound abuse
limit_req_zone $binary_remote_addr zone=sts:1m rate=10r/s;

location /sts/ {
    limit_req zone=sts burst=50 nodelay;
    proxy_pass http://127.0.0.1:8470;
}

# headscale's API is for local use only (the headscale CLI uses its unix
# socket); "/api" rather than "/api/" also covers "/api" itself
location /api {
    return 404;
}
```

The endpoint is unauthenticated until a token is verified, so rate-limit
it. headscale-sts itself caps token size and fetches an issuer's signing
keys at most once per 10 seconds, however many tokens with unknown key IDs
it receives.

## Build and test

```sh
go build .
go test ./...
```

or install directly:

```sh
go install github.com/fredrikekre/headscale-sts@latest
```

Pushing a `v*` tag builds static linux amd64/arm64 binaries (stamped with
the version, see `headscale-sts -version`) and publishes them with a
SHA256SUMS file and build provenance attestations as a GitHub release:

```sh
git tag v0.2.0 && git push origin v0.2.0
```

Tests run fully offline; OIDC verification is tested against a fake issuer
served from `httptest`.

## Integration test

CI also runs [integration/run.sh](integration/run.sh): it brings up a local
headscale and headscale-sts, exchanges the CI job's own GitHub OIDC token
for a preauth key, registers a tailscale node (userspace networking) with
the minted key, and verifies that the node is registered and tagged in
headscale — the exact production flow with no mocks. To run it outside
GitHub Actions, get tokens from the bundled fake issuer:

```sh
go build -o headscale-sts .
go run ./integration/fakeissuer -claims '{"repository":"my/repo"}' &
ISSUER=http://127.0.0.1:19999 \
    ACTIONS_ID_TOKEN_REQUEST_URL=http://127.0.0.1:19999/token \
    REPOSITORY=my/repo ./integration/run.sh
```

(Requires `headscale`, `tailscale`, and `tailscaled` on `PATH` or pointed to
with the corresponding environment variables; `tailscaled` is started with
sudo.)
