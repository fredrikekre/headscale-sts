package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const validConfig = `
listen: "127.0.0.1:9999"
headscale:
  url: http://127.0.0.1:8080
  client_secret_env: HEADSCALE_CLIENT_SECRET
trusts:
  - issuer: https://token.actions.githubusercontent.com
    audience: https://headscale.example.org/sts
    rules:
      - match:
          repository: Org/Repo
          ref: refs/heads/master
        tags: [tag:logsync]
        key:
          ephemeral: true
          reusable: false
          expiry: 5m
`

func TestParseConfig(t *testing.T) {
	cfg, err := ParseConfig([]byte(validConfig))
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	if cfg.Listen != "127.0.0.1:9999" {
		t.Errorf("Listen = %q", cfg.Listen)
	}
	if cfg.Headscale.ClientSecretEnv != "HEADSCALE_CLIENT_SECRET" {
		t.Errorf("ClientSecretEnv = %q", cfg.Headscale.ClientSecretEnv)
	}
	rule := cfg.Trusts[0].Rules[0]
	if rule.Match["repository"] != "Org/Repo" {
		t.Errorf("Match = %v", rule.Match)
	}
	if !rule.Key.ephemeral() || rule.Key.reusable() || rule.Key.expiry() != 5*time.Minute {
		t.Errorf("KeyParams = %+v", rule.Key)
	}
}

func TestParseConfigDefaults(t *testing.T) {
	cfg, err := ParseConfig([]byte(`
headscale:
  url: http://127.0.0.1:8080
  client_secret_env: HEADSCALE_CLIENT_SECRET
trusts:
  - issuer: https://issuer.example.org
    audience: aud
    rules:
      - match: {repository: Org/Repo}
        tags: [tag:ci]
`))
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	if cfg.Listen != "127.0.0.1:8470" {
		t.Errorf("default Listen = %q", cfg.Listen)
	}
	rule := cfg.Trusts[0].Rules[0]
	if !rule.Key.ephemeral() {
		t.Error("default ephemeral should be true")
	}
	if rule.Key.reusable() {
		t.Error("default reusable should be false")
	}
	if rule.Key.expiry() != 5*time.Minute {
		t.Errorf("default expiry = %v", rule.Key.expiry())
	}
}

func TestLoadConfigEmptyClientSecretFile(t *testing.T) {
	dir := t.TempDir()
	secretfile := filepath.Join(dir, "client-secret")
	if err := os.WriteFile(secretfile, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	configfile := filepath.Join(dir, "config.yaml")
	config := `
headscale:
  url: http://127.0.0.1:8080
  client_secret_file: ` + secretfile + `
trusts:
  - issuer: https://issuer.example.org
    audience: aud
    rules:
      - match: {repository: Org/Repo}
        tags: [tag:ci]
`
	if err := os.WriteFile(configfile, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(configfile); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Errorf("empty client_secret_file: err = %v", err)
	}
}

// The example config in the repository must always be valid.
func TestExampleConfig(t *testing.T) {
	data, err := os.ReadFile("config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseConfig(data)
	if err != nil {
		t.Fatalf("ParseConfig(config.example.yaml): %v", err)
	}
	if len(cfg.Trusts) == 0 || len(cfg.Trusts[0].Rules) == 0 {
		t.Error("example config should have a trust with rules")
	}
}

func TestParseConfigErrors(t *testing.T) {
	cases := map[string]struct {
		config  string
		wantErr string
	}{
		"missing headscale url": {
			config: `
headscale: {client_secret_env: HEADSCALE_CLIENT_SECRET}
trusts:
  - issuer: https://i
    audience: a
    rules: [{match: {r: v}, tags: [tag:ci]}]
`,
			wantErr: "headscale.url",
		},
		"missing client secret": {
			config: `
headscale: {url: http://127.0.0.1:8080}
trusts:
  - issuer: https://i
    audience: a
    rules: [{match: {r: v}, tags: [tag:ci]}]
`,
			wantErr: "one of headscale.client_secret_file and headscale.client_secret_env must be set",
		},
		"remote http headscale": {
			config: `
headscale: {url: http://headscale.example.org, client_secret_env: E}
trusts:
  - issuer: https://i
    audience: a
    rules: [{match: {r: v}, tags: [tag:ci]}]
`,
			wantErr: "must use https",
		},
		"remote http issuer": {
			config: `
headscale: {url: http://127.0.0.1:8080, client_secret_env: E}
trusts:
  - issuer: http://issuer.example.org
    audience: a
    rules: [{match: {r: v}, tags: [tag:ci]}]
`,
			wantErr: "must use https",
		},
		"relative issuer": {
			config: `
headscale: {url: http://127.0.0.1:8080, client_secret_env: E}
trusts:
  - issuer: issuer.example.org
    audience: a
    rules: [{match: {r: v}, tags: [tag:ci]}]
`,
			wantErr: "not an absolute URL",
		},
		"no trusts": {
			config:  `headscale: {url: http://127.0.0.1:8080, client_secret_env: HEADSCALE_CLIENT_SECRET}`,
			wantErr: "at least one trust",
		},
		"missing audience": {
			config: `
headscale: {url: http://127.0.0.1:8080, client_secret_env: HEADSCALE_CLIENT_SECRET}
trusts:
  - issuer: https://i
    rules: [{match: {r: v}, tags: [tag:ci]}]
`,
			wantErr: "audience",
		},
		"empty match": {
			config: `
headscale: {url: http://127.0.0.1:8080, client_secret_env: HEADSCALE_CLIENT_SECRET}
trusts:
  - issuer: https://i
    audience: a
    rules: [{tags: [tag:ci]}]
`,
			wantErr: "match",
		},
		"no tags": {
			config: `
headscale: {url: http://127.0.0.1:8080, client_secret_env: HEADSCALE_CLIENT_SECRET}
trusts:
  - issuer: https://i
    audience: a
    rules: [{match: {r: v}}]
`,
			wantErr: "tag",
		},
		"bad tag prefix": {
			config: `
headscale: {url: http://127.0.0.1:8080, client_secret_env: HEADSCALE_CLIENT_SECRET}
trusts:
  - issuer: https://i
    audience: a
    rules: [{match: {r: v}, tags: [logsync]}]
`,
			wantErr: `must start with "tag:"`,
		},
		"unknown field": {
			config: `
headscale: {url: http://127.0.0.1:8080, client_secret_env: HEADSCALE_CLIENT_SECRET}
trusts:
  - issuer: https://i
    audience: a
    rules: [{match: {r: v}, tags: [tag:ci]}]
bogus: field
`,
			wantErr: "bogus",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ParseConfig([]byte(tc.config))
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error %q does not contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestCheckSecureURL(t *testing.T) {
	for _, ok := range []string{
		"https://issuer.example.org", "https://1.2.3.4:8443/path",
		"http://127.0.0.1:8080", "http://localhost:8080", "http://[::1]:8080", "http://127.1.2.3",
	} {
		if err := checkSecureURL(ok); err != nil {
			t.Errorf("checkSecureURL(%q): %v", ok, err)
		}
	}
	for _, bad := range []string{
		"http://issuer.example.org", "http://10.0.0.1:8080", "http://localhost.example.org",
		"ftp://issuer.example.org", "issuer.example.org", "", "https://",
	} {
		if err := checkSecureURL(bad); err == nil {
			t.Errorf("checkSecureURL(%q): expected error", bad)
		}
	}
}

func TestLoadConfigClientSecretFile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	if err := os.WriteFile(filepath.Join(dir, "client-secret"), []byte("hskey-client-id-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	configfile := filepath.Join(dir, "config.yaml")
	config := `
headscale:
  url: http://127.0.0.1:8080
  client_secret_file: ${CREDENTIALS_DIRECTORY}/client-secret
trusts:
  - issuer: https://issuer.example.org
    audience: aud
    rules:
      - match: {repository: Org/Repo}
        tags: [tag:ci]
`
	if err := os.WriteFile(configfile, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(configfile)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Headscale.ClientSecret != "hskey-client-id-secret" {
		t.Errorf("ClientSecret = %q", cfg.Headscale.ClientSecret)
	}
	if _, ok := NewHeadscaleClient(cfg.Headscale).(*oauthClient); !ok {
		t.Error("a client secret should make an OAuth client")
	}
}

func TestLoadConfigClientSecretEnv(t *testing.T) {
	dir := t.TempDir()
	configfile := filepath.Join(dir, "config.yaml")
	config := `
headscale:
  url: http://127.0.0.1:8080
  client_secret_env: TEST_HEADSCALE_CLIENT_SECRET
trusts:
  - issuer: https://issuer.example.org
    audience: aud
    rules:
      - match: {repository: Org/Repo}
        tags: [tag:ci]
`
	if err := os.WriteFile(configfile, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_HEADSCALE_CLIENT_SECRET", "envsecret")
	cfg, err := LoadConfig(configfile)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Headscale.ClientSecret != "envsecret" {
		t.Errorf("ClientSecret = %q", cfg.Headscale.ClientSecret)
	}
	t.Setenv("TEST_HEADSCALE_CLIENT_SECRET", "")
	if _, err := LoadConfig(configfile); err == nil || !strings.Contains(err.Error(), "client_secret_env") {
		t.Errorf("empty client_secret_env: err = %v", err)
	}
}

func TestParseConfigCredentialConflicts(t *testing.T) {
	config := `
headscale: {url: http://127.0.0.1:8080, client_secret_env: E, client_secret_file: /nonexistent}
trusts:
  - issuer: https://i
    audience: a
    rules: [{match: {r: v}, tags: [tag:ci]}]
`
	if _, err := ParseConfig([]byte(config)); err == nil || !strings.Contains(err.Error(), "only one of") {
		t.Errorf("err = %v", err)
	}
}

// A config with an API key, e.g. from before v0.4.0, must fail to load,
// with or without a client secret, so that the service does not start
// with an admin key after an upgrade.
func TestParseConfigRemovedAPIKey(t *testing.T) {
	for _, option := range []string{"api_key", "api_key_file", "api_key_env"} {
		for _, secret := range []string{"", ", client_secret_file: /f"} {
			config := `
headscale: {url: http://127.0.0.1:8080, ` + option + `: K` + secret + `}
trusts:
  - issuer: https://i
    audience: a
    rules: [{match: {r: v}, tags: [tag:ci]}]
`
			want := "headscale." + option + " is no longer supported"
			if _, err := ParseConfig([]byte(config)); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s%s: err = %v, want %q", option, secret, err, want)
			}
		}
	}
}

func TestParseConfigKeyExpiry(t *testing.T) {
	for _, tc := range []struct {
		credential, expiry, err string
	}{
		{"client_secret_env: S", "-1m", "must not be negative"},
		{"client_secret_env: S", "2160h", ""},
		{"client_secret_env: S", "2160h1s", "at most 90 days"},
		{"client_secret_file: /f", "2161h", "at most 90 days"},
		{"client_secret_env: S", "0s", ""},
	} {
		config := `
headscale: {url: http://127.0.0.1:8080, ` + tc.credential + `}
trusts:
  - issuer: https://i
    audience: a
    rules: [{match: {r: v}, tags: [tag:ci], key: {expiry: ` + tc.expiry + `}}]
`
		_, err := ParseConfig([]byte(config))
		if tc.err == "" && err != nil || tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)) {
			t.Errorf("%s, expiry %s: err = %v, want %q", tc.credential, tc.expiry, err, tc.err)
		}
	}
}
