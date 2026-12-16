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
  api_key_env: HEADSCALE_API_KEY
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
	if cfg.Headscale.APIKeyEnv != "HEADSCALE_API_KEY" {
		t.Errorf("APIKeyEnv = %q", cfg.Headscale.APIKeyEnv)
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
  api_key_env: HEADSCALE_API_KEY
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

func TestLoadConfigAPIKeyFile(t *testing.T) {
	dir := t.TempDir()
	keyfile := filepath.Join(dir, "apikey")
	if err := os.WriteFile(keyfile, []byte("filekey\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	configfile := filepath.Join(dir, "config.yaml")
	config := `
headscale:
  url: http://127.0.0.1:8080
  api_key_file: ` + keyfile + `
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
	if cfg.Headscale.APIKey != "filekey" {
		t.Errorf("APIKey from file = %q", cfg.Headscale.APIKey)
	}
}

// api_key_file supports env expansion, e.g. systemd's $CREDENTIALS_DIRECTORY.
func TestLoadConfigAPIKeyFileEnvExpansion(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "apikey"), []byte("envkey"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	configfile := filepath.Join(dir, "config.yaml")
	config := `
headscale:
  url: http://127.0.0.1:8080
  api_key_file: ${CREDENTIALS_DIRECTORY}/apikey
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
	if cfg.Headscale.APIKey != "envkey" {
		t.Errorf("APIKey = %q", cfg.Headscale.APIKey)
	}
}

func TestLoadConfigAPIKeyEnv(t *testing.T) {
	dir := t.TempDir()
	configfile := filepath.Join(dir, "config.yaml")
	config := `
headscale:
  url: http://127.0.0.1:8080
  api_key_env: TEST_HEADSCALE_API_KEY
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
	t.Setenv("TEST_HEADSCALE_API_KEY", "envkey\n")
	cfg, err := LoadConfig(configfile)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Headscale.APIKey != "envkey" {
		t.Errorf("APIKey = %q", cfg.Headscale.APIKey)
	}
	t.Setenv("TEST_HEADSCALE_API_KEY", "")
	if _, err := LoadConfig(configfile); err == nil || !strings.Contains(err.Error(), "TEST_HEADSCALE_API_KEY") {
		t.Errorf("empty api_key_env: err = %v", err)
	}
}

func TestLoadConfigEmptyAPIKeyFile(t *testing.T) {
	dir := t.TempDir()
	keyfile := filepath.Join(dir, "apikey")
	if err := os.WriteFile(keyfile, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	configfile := filepath.Join(dir, "config.yaml")
	config := `
headscale:
  url: http://127.0.0.1:8080
  api_key_file: ` + keyfile + `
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
		t.Errorf("empty api_key_file: err = %v", err)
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
headscale: {api_key_env: HEADSCALE_API_KEY}
trusts:
  - issuer: https://i
    audience: a
    rules: [{match: {r: v}, tags: [tag:ci]}]
`,
			wantErr: "headscale.url",
		},
		"missing api key": {
			config: `
headscale: {url: http://127.0.0.1:8080}
trusts:
  - issuer: https://i
    audience: a
    rules: [{match: {r: v}, tags: [tag:ci]}]
`,
			wantErr: "api_key",
		},
		"inline api key": {
			config: `
headscale: {url: http://127.0.0.1:8080, api_key: secret}
trusts:
  - issuer: https://i
    audience: a
    rules: [{match: {r: v}, tags: [tag:ci]}]
`,
			wantErr: "api_key is no longer supported",
		},
		"both api key file and env": {
			config: `
headscale: {url: http://127.0.0.1:8080, api_key_env: E, api_key_file: /nonexistent}
trusts:
  - issuer: https://i
    audience: a
    rules: [{match: {r: v}, tags: [tag:ci]}]
`,
			wantErr: "only one of",
		},
		"remote http headscale": {
			config: `
headscale: {url: http://headscale.example.org, api_key_env: E}
trusts:
  - issuer: https://i
    audience: a
    rules: [{match: {r: v}, tags: [tag:ci]}]
`,
			wantErr: "must use https",
		},
		"remote http issuer": {
			config: `
headscale: {url: http://127.0.0.1:8080, api_key_env: E}
trusts:
  - issuer: http://issuer.example.org
    audience: a
    rules: [{match: {r: v}, tags: [tag:ci]}]
`,
			wantErr: "must use https",
		},
		"relative issuer": {
			config: `
headscale: {url: http://127.0.0.1:8080, api_key_env: E}
trusts:
  - issuer: issuer.example.org
    audience: a
    rules: [{match: {r: v}, tags: [tag:ci]}]
`,
			wantErr: "not an absolute URL",
		},
		"no trusts": {
			config:  `headscale: {url: http://127.0.0.1:8080, api_key_env: HEADSCALE_API_KEY}`,
			wantErr: "at least one trust",
		},
		"missing audience": {
			config: `
headscale: {url: http://127.0.0.1:8080, api_key_env: HEADSCALE_API_KEY}
trusts:
  - issuer: https://i
    rules: [{match: {r: v}, tags: [tag:ci]}]
`,
			wantErr: "audience",
		},
		"empty match": {
			config: `
headscale: {url: http://127.0.0.1:8080, api_key_env: HEADSCALE_API_KEY}
trusts:
  - issuer: https://i
    audience: a
    rules: [{tags: [tag:ci]}]
`,
			wantErr: "match",
		},
		"no tags": {
			config: `
headscale: {url: http://127.0.0.1:8080, api_key_env: HEADSCALE_API_KEY}
trusts:
  - issuer: https://i
    audience: a
    rules: [{match: {r: v}}]
`,
			wantErr: "tag",
		},
		"bad tag prefix": {
			config: `
headscale: {url: http://127.0.0.1:8080, api_key_env: HEADSCALE_API_KEY}
trusts:
  - issuer: https://i
    audience: a
    rules: [{match: {r: v}, tags: [logsync]}]
`,
			wantErr: `must start with "tag:"`,
		},
		"unknown field": {
			config: `
headscale: {url: http://127.0.0.1:8080, api_key_env: HEADSCALE_API_KEY}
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
