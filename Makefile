# Deploys headscale-sts on the headscale host: downloads the release binary
# (checksum verified), installs the systemd unit, and creates the config and
# API key files if they do not exist. Privileged commands run with sudo
# unless make is invoked as root.
#
# The config is installed from a local (gitignored) config.yaml, created for
# the deployment based on config.example.yaml. The apikey target only runs
# when the file is missing, so `make install` never rotates the key; to
# rotate it: sudo rm /etc/headscale-sts/apikey && make install restart, then
# expire the old key with `headscale apikeys expire` (see the README).

VERSION           ?= v0.3.1
ARCH              ?= $(shell uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
APIKEY_EXPIRATION ?= 3650d

PREFIX   ?= /usr/local
BIN      := $(PREFIX)/bin/headscale-sts
UNIT     := /etc/systemd/system/headscale-sts.service
CONF_DIR := /etc/headscale-sts
CONFIG   := $(CONF_DIR)/config.yaml
APIKEY   := $(CONF_DIR)/apikey

ATTESTATION       ?= auto

REPO        := fredrikekre/headscale-sts
RELEASE_BIN := headscale-sts-$(VERSION)-linux-$(ARCH)
RELEASE_URL := https://github.com/$(REPO)/releases/download/$(VERSION)

# Prefix privileged commands with sudo unless already running as root
SUDO := $(shell test $$(id -u) -eq 0 || echo sudo)

# Do not leave half-written targets behind on error (e.g. a failed
# `headscale apikeys create` must not leave an empty apikey file).
.DELETE_ON_ERROR:

.PHONY: install restart clean

install: $(BIN) $(UNIT) $(CONFIG) $(APIKEY)
	@# Older versions installed the config world-readable
	$(SUDO) chmod 600 $(CONFIG)
	$(SUDO) systemctl enable --now headscale-sts

restart:
	$(SUDO) systemctl restart headscale-sts

# Download the release binary and its checksums
$(RELEASE_BIN):
	curl -fsSLO $(RELEASE_URL)/$(RELEASE_BIN)

SHA256SUMS-$(VERSION):
	curl -fsSL -o $@ $(RELEASE_URL)/SHA256SUMS

# Install the release binary after verifying it, right before installing, so
# that a binary downloaded by an earlier run is verified too (under the
# ATTESTATION policy of this run). The checksum is verified, and the build
# provenance if the GitHub CLI is available and logged in: the checksum file
# comes from the same release, so it only guards against corruption, while
# the provenance attestation shows that the binary was built by the release
# workflow from the tag of the requested VERSION. ATTESTATION=require makes the
# provenance check mandatory and ATTESTATION=skip skips it (releases up to
# v0.2.0 have no attestations).
ATTEST_VERIFY := gh attestation verify $(RELEASE_BIN) --repo $(REPO) \
	--signer-workflow $(REPO)/.github/workflows/release.yml \
	--source-ref refs/tags/$(VERSION)

$(BIN): $(RELEASE_BIN) SHA256SUMS-$(VERSION)
	sha256sum -c --ignore-missing SHA256SUMS-$(VERSION)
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
	$(SUDO) install -m 755 -o root -g root $(RELEASE_BIN) $@

$(UNIT): headscale-sts.service
	$(SUDO) install -m 644 -o root -g root $< $@
	$(SUDO) systemctl daemon-reload

$(CONF_DIR):
	$(SUDO) install -d -m 755 -o root -g root $@

# Install the local (gitignored) config.yaml, root-only (the service gets it
# via LoadCredential=); re-installed when it changes (follow up with
# `make restart`).
$(CONFIG): config.yaml | $(CONF_DIR)
	$(SUDO) install -m 600 -o root -g root $< $@

config.yaml:
	$(error config.yaml not found: create it for this deployment, see config.example.yaml)

# Generate the headscale API key. Not regenerated as long as the file exists.
# The whole pipeline runs in a root shell since the output redirection must
# be able to write the file.
$(APIKEY): | $(CONF_DIR)
	$(SUDO) sh -c 'umask 077 && headscale apikeys create --expiration $(APIKEY_EXPIRATION) > $@'
	$(SUDO) chown root:root $@ && $(SUDO) chmod 600 $@

clean:
	rm -f headscale-sts-v*-linux-* SHA256SUMS-v*
