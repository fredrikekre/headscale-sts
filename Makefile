# Deploys headscale-sts on the headscale host: downloads the release binary
# (checksum verified), installs the systemd unit and the config, and creates
# the headscale credential if it does not exist. Privileged commands run
# with sudo unless make is invoked as root.
#
# The config is installed from a local (gitignored) config.yaml, created for
# the deployment based on config.example.yaml.
#
# headscale-sts authenticates to headscale (>= 0.30) as an OAuth client,
# limited to creating auth keys with the tags in OAUTH_TAGS (comma
# separated; only needed to create the client). The config must read the
# client secret with the line
#   client_secret_file: "${CREDENTIALS_DIRECTORY}/client-secret"
# The client secret is created before anything else is installed, so that
# a failure leaves the previous deployment as it was. It is only created
# when it is missing, so `make install` never rotates it; see the README
# for rotating it.

VERSION    ?= v0.4.0
ARCH       ?= $(shell uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
OAUTH_TAGS ?=

PREFIX   ?= /usr/local
BIN      := $(PREFIX)/bin/headscale-sts
UNIT     := /etc/systemd/system/headscale-sts.service
CONF_DIR := /etc/headscale-sts
CONFIG   := $(CONF_DIR)/config.yaml
CLIENT_SECRET := $(CONF_DIR)/client-secret
# Left by deployments of headscale-sts < v0.4.0
APIKEY   := $(CONF_DIR)/apikey

# Accept only the headscale block format in config.example.yaml. Print one
# name per credential line, so missing, duplicate and unsupported options
# all fail the exact match below. Reject extra YAML documents since the
# service reads only the first one. headscale-sts would refuse to start
# with an API key, and the bundled unit only provides the client secret as
# a file (no environment for client_secret_env), so check before anything
# is changed.
define credential_from_config
/^[[:space:]]*(#|$$)/ { next };
/^[^[:space:]]/ {
    if (/^---([[:space:]]|$$)/ && seen) print "invalid";
    seen = 1;
    in_headscale = /^headscale:[[:space:]]*(#.*)?$$/;
    if (in_headscale && ++blocks > 1) print "invalid";
    next;
};
in_headscale {
    sub(/^ +/, "");
    if (/^api_key/) print "apikey";
    else if ($$0 == "client_secret_file: \"$${CREDENTIALS_DIRECTORY}/client-secret\"") print "client-secret";
    else if (!/^url: /) print "invalid";
}
endef
CONFIG_CREDENTIAL := $(shell test -f config.yaml && awk '$(credential_from_config)' config.yaml || echo invalid)
CLIENT_SECRET_OPTION := client_secret_file: "$${CREDENTIALS_DIRECTORY}/client-secret"
ifeq ($(CONFIG_CREDENTIAL),client-secret)
CONFIG_ERROR :=
else ifneq ($(filter apikey,$(CONFIG_CREDENTIAL)),)
CONFIG_ERROR := config.yaml uses an API key, which headscale-sts >= v0.4.0 does not support: replace it with the line `$(CLIENT_SECRET_OPTION)` under headscale: (see the README)
else
CONFIG_ERROR := cannot install config.yaml: use exactly one `$(CLIENT_SECRET_OPTION)` line under headscale:, in the block format of config.example.yaml (the unit cannot supply client_secret_env)
endif

ATTESTATION       ?= auto

REPO        := fredrikekre/headscale-sts
RELEASE_BIN := headscale-sts-$(VERSION)-linux-$(ARCH)
RELEASE_URL := https://github.com/$(REPO)/releases/download/$(VERSION)

# Prefix privileged commands with sudo unless already running as root
SUDO := $(shell test $$(id -u) -eq 0 || echo sudo)

# Do not leave half-written targets behind on error (e.g. a partial
# download).
.DELETE_ON_ERROR:

.PHONY: install restart clean FORCE credential-check config-check

install: $(BIN) $(CLIENT_SECRET) $(UNIT) $(CONFIG)
	@# Older versions installed the config world-readable
	$(SUDO) chmod 600 $(CONFIG)
	$(SUDO) systemctl enable --now headscale-sts
	@if $(SUDO) test -e $(APIKEY); then \
		echo "warning: $(APIKEY) is no longer used; delete it, and the API key in headscale (see the README)" >&2; \
	fi

# With "make install restart", wait for a successful install even under -j.
# A standalone "make restart" still needs no local configuration.
restart: $(filter install,$(MAKECMDGOALS))
	$(SUDO) systemctl restart headscale-sts

# Reject incompatible credential settings before downloading anything.
$(RELEASE_BIN) SHA256SUMS-$(VERSION): | credential-check

# Download the release binary and its checksums
$(RELEASE_BIN):
	curl -fsSLO $(RELEASE_URL)/$(RELEASE_BIN)

SHA256SUMS-$(VERSION):
	curl -fsSL -o $@ $(RELEASE_URL)/SHA256SUMS

# Verify the selected binary before running it, including on a cache hit.
# Check only the requested file so another cached architecture cannot
# satisfy the checksum check. The manifest comes from the same release
# and guards against corruption. The attestation ties the binary to the
# release workflow and tag. ATTESTATION=require makes the provenance
# check mandatory and ATTESTATION=skip skips it.
ATTEST_VERIFY := gh attestation verify $(RELEASE_BIN) --repo $(REPO) \
	--signer-workflow $(REPO)/.github/workflows/release.yml \
	--source-ref refs/tags/$(VERSION)

config-check: config.yaml $(RELEASE_BIN) SHA256SUMS-$(VERSION) | credential-check
	@set -e; sum=$$(sha256sum $(RELEASE_BIN)); \
	if ! grep -Fxq "$$sum" SHA256SUMS-$(VERSION); then \
		echo "error: no matching checksum for $(RELEASE_BIN)" >&2; exit 1; \
	fi
	@if [ "$(ATTESTATION)" = skip ]; then \
		echo "warning: skipping build provenance verification (ATTESTATION=skip)"; \
	elif command -v gh > /dev/null && gh auth status > /dev/null 2>&1; then \
		echo '$(ATTEST_VERIFY)'; \
		$(ATTEST_VERIFY); \
	elif [ "$(ATTESTATION)" = require ]; then \
		echo "error: build provenance verification requires the GitHub CLI (gh), logged in" >&2; \
		exit 1; \
	else \
		echo "warning: gh is not installed or not logged in; skipping build provenance verification" >&2; \
	fi
	chmod u+x $(RELEASE_BIN)
	./$(RELEASE_BIN) --check-config --config config.yaml

# A cached release may be older than the installed binary. Always compare
# their contents after validation and successful client provisioning.
$(BIN): FORCE | $(CLIENT_SECRET)
	@if ! test -x $@ || ! cmp -s $(RELEASE_BIN) $@; then \
		$(SUDO) install -m 755 -o root -g root $(RELEASE_BIN) $@; \
	fi

# The unit and the config are compared with the installed files instead of
# relying on timestamps, which need not be newer (e.g. the unit installed
# by an older version, or a config restored from a backup). systemd is only
# reloaded once the unit is installed.
$(UNIT): headscale-sts.service FORCE | $(BIN)
	@set -e; if ! cmp -s $< $@; then \
		echo "installing $@"; \
		$(SUDO) install -m 644 $< $@; \
		$(SUDO) systemctl daemon-reload; \
	fi

$(CONF_DIR): | config-check
	$(SUDO) install -d -m 755 -o root -g root $@

# Install the local (gitignored) config.yaml, root-only (the service gets it
# via LoadCredential=); re-installed when it changes (follow up with
# `make restart`).
$(CONFIG): config.yaml FORCE | $(CONF_DIR) $(BIN)
	@set -e; if ! $(SUDO) cmp -s $< $@; then \
		echo "installing $@"; \
		$(SUDO) install -m 600 -o root -g root $< $@; \
	fi

config.yaml:
	$(error config.yaml not found: create it for this deployment, see config.example.yaml)

credential-check: config.yaml
	$(if $(CONFIG_ERROR),$(error $(CONFIG_ERROR)))

# Create the OAuth client. Not recreated as long as the file exists. The
# client may only create auth keys, with the tags in OAUTH_TAGS (and tags
# those own), which must be every tag of the config's rules.
#
# The client secret is printed by headscale, into a private temporary file
# next to the target, renamed into place only if headscale succeeded and
# printed something, and removed otherwise: written directly, a failed
# command would leave an empty file that the next run would take for the
# secret (.DELETE_ON_ERROR cannot remove it, since make runs unprivileged
# and the directory is root's). Everything runs in a root shell, which
# creates the file, owned by root and 0600.
$(CLIENT_SECRET): | $(CONF_DIR) config-check
	$(if $(OAUTH_TAGS),,$(error set OAUTH_TAGS to the tags of the config's rules, comma separated, e.g. OAUTH_TAGS=tag:ci))
	$(SUDO) sh -c 'set -e; umask 077; \
		tmp=$$(mktemp $(@D)/.$(@F).XXXXXX); trap "rm -f \"$$tmp\"" EXIT; \
		headscale api oauth-clients create auth_keys --tags $(OAUTH_TAGS) --description headscale-sts > "$$tmp"; \
		if ! test -s "$$tmp"; then echo "error: headscale printed no client secret" >&2; exit 1; fi; \
		mv "$$tmp" $@'

clean:
	rm -f headscale-sts-v*-linux-* SHA256SUMS-v*
