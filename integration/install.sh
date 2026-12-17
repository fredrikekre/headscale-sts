#!/usr/bin/env bash
# Exercise the installer without root, a network connection or a running service.
set -euo pipefail

dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
release=headscale-sts-vtest-linux-amd64
go build -o "$dir/$release" .
cp Makefile headscale-sts.service config.example.yaml "$dir/"
cd "$dir"
mkdir stubs etc
export PATH="$PWD/stubs:$PATH"

cat > stubs/headscale <<'SH'
#!/bin/sh
echo "$*" >> calls
case "$*" in
    "api oauth-clients create "*)
        if [ -f fail ]; then echo partial; exit 1; fi
        echo oauth-secret ;;
    *) exit 1 ;;
esac
SH
cat > stubs/install <<'SH'
#!/bin/sh
# Drop -o root -g root from the binary and config installs.
if [ "$#" = 8 ]; then set -- "$1" "$2" "$7" "$8"; fi
if [ -f fail-bin ] && [ "$4" = bin ]; then exit 1; fi
exec /usr/bin/install "$@"
SH
printf '#!/bin/sh\necho "$*" >> events\n' > stubs/systemctl
printf '#!/bin/sh\nexit 1\n' > stubs/curl
chmod +x stubs/*

# A downloaded release has no execute bit.
chmod 644 "$release"
sha256sum "$release" > SHA256SUMS-vtest

deploy() {
    make -s install VERSION=vtest ARCH=amd64 ATTESTATION=skip SUDO= \
        BIN=bin UNIT=unit CONF_DIR=etc OAUTH_TAGS=tag:ci "$@"
}

expect_failure() {
    if deploy "$@" > log 2>&1; then
        cat log >&2
        echo "expected make install to fail" >&2
        exit 1
    fi
}

# Invalid or unsupported configurations must fail before anything is changed.
oauth=$(grep '^  client_secret_file:' config.example.yaml)
# shellcheck disable=SC2016 # The service expands this variable at startup.
api='  api_key_file: "${CREDENTIALS_DIRECTORY}/apikey"'
for option in '' "$api" '  api_key_env: KEY' '  client_secret_env: SECRET' \
    '  "client\x5fsecret_file": "/secret"' '  "client_secret_file": "/secret"' \
    '  client_secret_file: "/other"' "$oauth"$'\n'"$api" "$oauth"$'\n'"$oauth"; do
    printf 'headscale:\n  url: http://127.0.0.1:8080\n%s\n' "$option" > config.yaml
    expect_failure -j4
done
echo 'headscale: {url: "http://127.0.0.1:8080", client_secret_file: "/secret"}' > config.yaml
expect_failure
echo '---' >> config.yaml
cat config.example.yaml >> config.yaml
expect_failure
: > config.yaml
expect_failure
cp config.example.yaml config.yaml
chmod 000 config.yaml
if [[ ! -r config.yaml ]]; then expect_failure; fi
chmod 600 config.yaml
[[ ! -e calls && ! -e bin && ! -e unit && ! -e etc/config.yaml ]]

# An API key deployment, as installed by headscale-sts < v0.4.0.
echo api-key > etc/apikey
echo old > bin
chmod 755 bin
sed 's|^LoadCredential=client-secret:.*|LoadCredential=apikey:/etc/headscale-sts/apikey|' \
    headscale-sts.service > unit
sed "s|^  client_secret_file:.*|$api|" config.example.yaml > config.yaml
cp config.yaml etc/config.yaml
cp unit old-unit
cp config.yaml old-config

check_old_deployment() {
    grep -qx old bin
    cmp old-unit unit
    cmp old-config etc/config.yaml
    [[ ! -e events ]]
}

# Upgrading without moving the config to an OAuth client changes nothing.
expect_failure -j4 restart
grep -q 'uses an API key' log
[[ ! -e calls ]]
check_old_deployment

# Fail before provisioning or restarting if the selected release is corrupt.
cp config.example.yaml config.yaml
mv "$release" good-release
echo corrupt > "$release"
expect_failure -j4 restart
grep -q 'no matching checksum' log
[[ ! -x "$release" && ! -e calls ]]
check_old_deployment
mv good-release "$release"

# A matching checksum for a different architecture is insufficient.
mv SHA256SUMS-vtest manifest
echo other > headscale-sts-vtest-linux-arm64
sha256sum headscale-sts-vtest-linux-arm64 > SHA256SUMS-vtest
expect_failure -j4 restart
grep -q 'no matching checksum' log
[[ ! -x "$release" && ! -e calls ]]
check_old_deployment
mv manifest SHA256SUMS-vtest

# The v0.3 config may have an expiry that the OAuth API cannot accept.
sed 's/expiry: 5m/expiry: 2161h/' config.example.yaml > config.yaml
expect_failure -j4 restart
grep -q 'at most 90 days' log
[[ ! -e calls ]]
check_old_deployment

# Migrate while upgrading. If creating the client fails, nothing changes.
cp config.example.yaml config.yaml
# A restored config and cached release can predate the installed files.
touch -t 200001010000 "$release" SHA256SUMS-vtest config.yaml
touch fail
for jobs in 1 4; do
    : > calls
    expect_failure -j"$jobs" restart
    grep -q '^api oauth-clients create ' calls
    [[ ! -e etc/client-secret ]]
    check_old_deployment
done

rm fail
touch fail-bin
expect_failure -j4 restart
check_old_deployment
grep -qx 'oauth-secret' etc/client-secret

# Retry with the existing secret and restart only after install completes.
rm fail-bin
: > calls
deploy -j4 restart 2> log
[[ ! -s calls ]]
cmp "$release" bin
cmp config.yaml etc/config.yaml
cmp headscale-sts.service unit
grep -qx 'oauth-secret' etc/client-secret
grep -q 'etc/apikey is no longer used' log
printf '%s\n' 'daemon-reload' 'enable --now headscale-sts' 'restart headscale-sts' | cmp - events

# An unchanged binary is not reinstalled, and restart also works on its own.
touch fail-bin
: > events
deploy -j4 2> log
mv config.yaml saved-config
make -s restart SUDO=
printf '%s\n' 'enable --now headscale-sts' 'restart headscale-sts' | cmp - events
