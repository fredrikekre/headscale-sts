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
      │                           │  POST /api/v2/…/keys     │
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

### Workload identity federation (Tailscale client)

headscale-sts also serves the two Tailscale API endpoints that the
Tailscale client uses for workload identity federation, so that `tailscale
up` can log in with an ID token directly. (v0.3.1 and earlier have neither
the endpoints nor the `client_id` option, and refuse a config with it.)

```sh
tailscale up --login-server=https://headscale.example.org \
    --client-id=hssts-fed-3f9a1c0b7e2d --id-token="$OIDC" --advertise-tags=tag:ci
```

or, with `--audience` instead of `--id-token`, fetches the ID token from the
platform itself (GitHub Actions, AWS, GCP, Azure). The client sends these
requests to its login server, so the reverse proxy in front of headscale
routes them here (see [Deployment](#deployment)):

- `POST /api/v2/oauth/token-exchange`: a form with `client_id` and `jwt`
  (the ID token). The token is verified against the trusts with that
  `client_id` (see [Configuration](#configuration)) and their rules, and is
  used up as on `/sts/authkey`. Answers as an OAuth token endpoint: an access
  token valid for 5 minutes, or `401 invalid_client` for an unknown client
  ID, `400 invalid_grant` for a token that is refused (why is logged).
- `POST /api/v2/tailnet/-/keys`: with the access token (as the HTTP Basic
  user name, as the client sends it, or as a bearer token), creates one auth
  key, under the rule the ID token matched: its tags must be among the
  rule's (`403` otherwise; the client sends its `--advertise-tags`), it is
  reusable only if the rule's `key.reusable` is true, and expires no later
  than the rule's `key.expiry`. It is ephemeral if the client asks for it,
  which the Tailscale client does unless the client ID ends in
  `?ephemeral=false` (the GitHub Action always asks), or if the rule sets
  `key.ephemeral: true`; unlike on `/sts/authkey`, a rule without
  `key.ephemeral` leaves it to the client. `preauthorized` is not
  supported. The first request with an access token uses it up, whether
  it creates a key or is refused.

The client ID is not a secret: what makes a token acceptable is the trust's
issuer, audience and rules, as on `/sts/authkey`. Any name of letters,
digits, `.`, `_` and `-` works; to make one in the form headscale gives its
own federated identities (`fed-` and 12 hex digits), with a prefix that
says it is headscale-sts's:

```sh
echo "hssts-fed-$(openssl rand -hex 6)"
```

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
headscale. Redirects from headscale are not followed at all, since the
requests carry the credential.

headscale-sts authenticates to headscale (>= 0.30) as an OAuth client
(`client_secret_file` or `client_secret_env`). The client can only create
auth keys, and only with its own tags (or tags those own), so a leaked
secret cannot be used to administer headscale. It can still list and revoke
the tailnet's auth keys, though, so keep it as safe as any credential.
Create it with the `auth_keys` scope and every tag the rules use:

```sh
headscale api oauth-clients create auth_keys --tags tag:ci,tag:buildkite-ci
```

headscale-sts trades the secret for an access token
(`POST /api/v2/oauth/token`, valid for an hour, limited to the `auth_keys`
scope and reused until shortly before it expires), and mints keys with
`POST /api/v2/tailnet/-/keys`. A rule with a tag the client does not hold
fails with 502. An OAuth client cannot be changed, so when the rules get a
new tag, replace the client (see [Deployment](#deployment)).

The secret cannot be stored in the config file itself, so that it does not
end up wherever config files get copied.

headscale-sts up to v0.3 authenticated with an API key, which has full
admin access to headscale, and supports headscale 0.29. Since v0.4.0, a
config with an API key (`api_key_file` or `api_key_env`) fails to load, so
that an upgrade cannot leave the service running with an admin key; see
[Upgrading from v0.3](#upgrading-from-v03).

Rules must mint tagged keys (`tags` is required): tagged keys are not tied
to a headscale user, and the tag is what ACL policies key on.

## Workload usage (GitHub Actions)

With a trust with `client_id: hssts-fed-3f9a1c0b7e2d`, the
[Tailscale GitHub Action](https://github.com/tailscale/github-action) logs
in with workload identity federation:

```yaml
permissions:
  id-token: write

steps:
  - uses: tailscale/github-action@<pinned>
    with:
      oauth-client-id: hssts-fed-3f9a1c0b7e2d
      audience: headscale.example.org/hssts-fed-3f9a1c0b7e2d
      tags: tag:ci
      args: --login-server=https://headscale.example.org
```

Or mint the key with `/sts/authkey` and pass it on:

```yaml
permissions:
  id-token: write

steps:
  - name: Mint tailnet key via OIDC
    id: mint
    run: |
      OIDC=$(curl -sf -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
        "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=headscale.example.org/hssts-fed-3f9a1c0b7e2d" | jq -r .value)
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
localhost and the credential never leaves the machine. Note that headscale
serves its API (`/api/v1/...`, `/api/v2/...`, including the OAuth token
endpoint) on the same listener as the control protocol that clients connect
to, so the reverse proxy in front of headscale must block it, as in the
example below, for the API, and so the credential, to be usable only from
the host itself.

The [Makefile](Makefile) deploys everything (privileged commands run with
sudo unless make is invoked as root):

```sh
# OAUTH_TAGS: the tags of the config's rules (those of config.example.yaml
# here), for creating the OAuth client
make install VERSION=v0.4.0 OAUTH_TAGS=tag:ci,tag:buildkite-ci
```

The config must use the `headscale:` block format of
[config.example.yaml](config.example.yaml), and read the client secret from
the file that the unit loads, on a line of its own, exactly as

```yaml
  client_secret_file: "${CREDENTIALS_DIRECTORY}/client-secret"
```

The installer rejects API keys and `client_secret_env` because the unit
only supplies the OAuth client secret as a file. `OAUTH_TAGS` is only
needed when creating the client.

On each run, `make install`

- downloads the release binary for the host architecture if missing and
  verifies its checksum against `SHA256SUMS`, even for cached downloads.
  If the [GitHub CLI](https://cli.github.com/) is installed and logged in,
  it also verifies the build provenance for the requested release tag with
  `gh attestation verify`. Otherwise it warns. Use `ATTESTATION=require`
  to require this check or `ATTESTATION=skip` to skip it.
- runs the verified binary with `--check-config --config config.yaml` to
  validate the configuration without reading the secret or starting the
  service
- creates the OAuth client if `/etc/headscale-sts/client-secret` is
  missing, with
  `headscale api oauth-clients create auth_keys --tags $OAUTH_TAGS`, and
  stores the secret there (0600). headscale prints it once at creation and
  stores it hashed, so it can never be re-read later.
- installs the binary as `/usr/local/bin/headscale-sts` if its contents
  differ, even if the cached release is older than the installed file
- installs [headscale-sts.service](headscale-sts.service) (a hardened unit:
  `DynamicUser`, with the config and the credential passed via
  `LoadCredential=`, exposed to the service under `$CREDENTIALS_DIRECTORY`
  which the example config refers to), re-installing it whenever it
  changes
- installs a locally created (gitignored) `config.yaml` — start from
  [config.example.yaml](config.example.yaml) — as
  `/etc/headscale-sts/config.yaml` (0600), re-installing it whenever its
  contents differ from the installed file
- enables and starts the service

If verification, configuration validation or client creation fails, the
installed binary, unit and config remain unchanged. Re-running the installer
preserves the client secret. Use `make install restart` to apply changes to
a running service. The restart waits for installation to succeed even with
parallel Make.

An OAuth client does not expire. To rotate it, or to give it the tags of
new rules, replace it and then delete the old one:

```sh
sudo headscale api oauth-clients list   # note the ID of the client in use
sudo rm /etc/headscale-sts/client-secret
make install restart OAUTH_TAGS=tag:ci,tag:buildkite-ci
# check that keys can be minted, then:
sudo headscale api oauth-clients delete <old ID>
```

Deleting the client also revokes its access tokens; until it is replaced,
headscale-sts responds 502. Rotate right away if the secret may have leaked.

### Upgrading from v0.3

headscale-sts v0.3 and earlier authenticate with an API key. The service
keeps working with headscale 0.30, whose v1 API still accepts API keys,
but v0.3's Makefile and README use the headscale 0.29 CLI
(`headscale apikeys`), which 0.30 removed: with headscale 0.30, they can no
longer create or rotate the API key. So upgrade headscale first, then move
headscale-sts to an OAuth client instead of rotating the API key:

1. Upgrade headscale to >= 0.30. The running headscale-sts v0.3 keeps
   working with its existing API key.
2. In `config.yaml`, check each rule's `key.expiry`. The OAuth API allows
   at most 90 days (`2160h`). Reduce any longer lifetimes before upgrading.
   Replace the `api_key_file` or `api_key_env` line with

   ```yaml
     client_secret_file: "${CREDENTIALS_DIRECTORY}/client-secret"
   ```

3. Create the OAuth client and install v0.4.0. Substitute the tags used
   by your rules.

   ```sh
   make install restart VERSION=v0.4.0 OAUTH_TAGS=tag:ci,tag:buildkite-ci
   ```

4. Check that keys can be minted, then delete the API key:

   ```sh
   sudo headscale api keys list
   sudo headscale api keys delete <prefix of the key in use>
   sudo rm /etc/headscale-sts/apikey
   ```

If the config still has an API key, `make install` stops before changing
anything, and v0.4.0 installed some other way refuses to start (with an
error naming the option). headscale 0.29 has no OAuth clients, so with
headscale 0.29 creating the client in step 3 fails, again before anything
is installed.

Front the service with the existing reverse proxy, e.g. (nginx):

```nginx
# in the http block: allow bursts from a CI fleet, but bound abuse
limit_req_zone $binary_remote_addr zone=sts:1m rate=10r/s;

location /sts/ {
    limit_req zone=sts burst=50 nodelay;
    proxy_pass http://127.0.0.1:8470;
}

# Workload identity federation: the Tailscale client sends these to its
# login server. They take the place of headscale's own endpoints.
location = /api/v2/oauth/token-exchange {
    limit_req zone=sts burst=50 nodelay;
    proxy_pass http://127.0.0.1:8470;
}
location ~ ^/api/v2/tailnet/[^/]+/keys$ {
    limit_req zone=sts burst=50 nodelay;
    proxy_pass http://127.0.0.1:8470;
}

# headscale's API is for local use only (the headscale CLI uses its unix
# socket); "/api" rather than "/api/" also covers "/api" itself
location /api {
    return 404;
}
```

(nginx picks the exact and regex locations over the `/api` prefix.) The
endpoints are unauthenticated until a token is verified, so rate-limit
them. headscale-sts itself caps token size and fetches an issuer's signing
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
git tag v0.4.0 && git push origin v0.4.0
```

Tests run fully offline; OIDC verification is tested against a fake issuer
served from `httptest`.

## Integration test

CI also runs [integration/run.sh](integration/run.sh): it brings up a local
headscale and headscale-sts, exchanges the CI job's own GitHub OIDC token
for a preauth key, registers a tailscale node (userspace networking) with
the minted key, and verifies that the node is registered and tagged in
headscale — the exact production flow with no mocks. It then logs the node
in again with `tailscale up --client-id --audience` (workload identity
federation), through [integration/proxy](integration/proxy), which routes
the Tailscale API paths to headscale-sts as the reverse proxy does. To run
it outside GitHub Actions, get tokens from the bundled fake issuer:

```sh
go build -o headscale-sts .
go build -o integration-proxy ./integration/proxy
go run ./integration/fakeissuer -claims '{"repository":"my/repo"}' &
ISSUER=http://127.0.0.1:19999 \
    ACTIONS_ID_TOKEN_REQUEST_URL=http://127.0.0.1:19999/token \
    REPOSITORY=my/repo ./integration/run.sh
```

(Requires `headscale`, `tailscale`, and `tailscaled` on `PATH` or pointed to
with the corresponding environment variables; `tailscaled` is started with
sudo.)

The test needs headscale >= 0.30, and authenticates headscale-sts with an
OAuth client. Until 0.30 is released, CI uses the 0.30.0-alpha.1
pre-release.
