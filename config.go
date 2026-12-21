package main

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Duration wraps time.Duration for YAML strings like "5m".
type Duration time.Duration

func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var s string
	if err := value.Decode(&s); err != nil {
		return err
	}
	dd, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	*d = Duration(dd)
	return nil
}

// maxKeyExpiry is the longest key lifetime that headscale's v2 API
// accepts.
const maxKeyExpiry = 90 * 24 * time.Hour

// KeyParams describe the preauth key minted for a matched rule.
type KeyParams struct {
	// Ephemeral and Reusable are pointers so that "unset" can be
	// distinguished from an explicit false; defaults are ephemeral=true,
	// reusable=false.
	Ephemeral *bool    `yaml:"ephemeral"`
	Reusable  *bool    `yaml:"reusable"`
	Expiry    Duration `yaml:"expiry"`
}

func (k *KeyParams) ephemeral() bool {
	if k.Ephemeral == nil {
		return true
	}
	return *k.Ephemeral
}

func (k *KeyParams) reusable() bool {
	if k.Reusable == nil {
		return false
	}
	return *k.Reusable
}

func (k *KeyParams) expiry() time.Duration {
	if k.Expiry == 0 {
		return 5 * time.Minute
	}
	return time.Duration(k.Expiry)
}

// Rule maps claims of a verified token to preauth key parameters. All
// claims in Match must be equal to the corresponding token claim.
type Rule struct {
	Match map[string]string `yaml:"match"`
	Tags  []string          `yaml:"tags"`
	Key   KeyParams         `yaml:"key"`
}

// Trust is a trusted token issuer together with the rules for tokens it
// issues.
type Trust struct {
	Issuer   string `yaml:"issuer"`
	Audience string `yaml:"audience"`
	// ClientID, if set, lets the Tailscale client exchange the issuer's
	// tokens for keys through workload identity federation (`tailscale up
	// --client-id <ClientID> --id-token ...`): its token exchange only
	// considers the trusts with the client ID it names. It is not a secret.
	ClientID string `yaml:"client_id"`
	Rules    []Rule `yaml:"rules"`
}

// HeadscaleConfig says where headscale (>= 0.30) is and how to
// authenticate to it: with an OAuth client secret, from client_secret_file
// or client_secret_env (exactly one must be set).
type HeadscaleConfig struct {
	URL              string `yaml:"url"`
	ClientSecretFile string `yaml:"client_secret_file"`
	ClientSecretEnv  string `yaml:"client_secret_env"`
	// The removed API key options. They are still parsed so that a config
	// using them fails with a helpful error instead of an unknown field
	// error.
	InlineAPIKey string `yaml:"api_key"`
	APIKeyFile   string `yaml:"api_key_file"`
	APIKeyEnv    string `yaml:"api_key_env"`

	// ClientSecret is resolved from client_secret_file or
	// client_secret_env by LoadConfig.
	ClientSecret string `yaml:"-"`
}

type Config struct {
	Listen    string          `yaml:"listen"`
	Headscale HeadscaleConfig `yaml:"headscale"`
	Trusts    []Trust         `yaml:"trusts"`
}

// parseConfigFile validates the configuration before the installer has
// provisioned the secret or systemd has set CREDENTIALS_DIRECTORY.
func parseConfigFile(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseConfig(data)
}

// LoadConfig parses the config file and resolves client_secret_file or
// client_secret_env into the client secret.
func LoadConfig(path string) (*Config, error) {
	cfg, err := parseConfigFile(path)
	if err != nil {
		return nil, err
	}
	hs := &cfg.Headscale
	if hs.ClientSecret, err = readSecret("client_secret", hs.ClientSecretFile, hs.ClientSecretEnv); err != nil {
		return nil, err
	}
	return cfg, nil
}

// readSecret reads the secret configured by the <option>_file or
// <option>_env options.
func readSecret(option, file, env string) (string, error) {
	switch {
	case file != "":
		// Environment variables are expanded so that the config can refer
		// to e.g. ${CREDENTIALS_DIRECTORY}/client-secret when the secret is
		// passed with systemd's LoadCredential=.
		data, err := os.ReadFile(os.ExpandEnv(file))
		if err != nil {
			return "", fmt.Errorf("reading %s_file: %w", option, err)
		}
		secret := strings.TrimSpace(string(data))
		if secret == "" {
			return "", fmt.Errorf("%s_file %s is empty", option, file)
		}
		return secret, nil
	case env != "":
		secret := strings.TrimSpace(os.Getenv(env))
		if secret == "" {
			return "", fmt.Errorf("%s_env: environment variable %s is unset or empty", option, env)
		}
		return secret, nil
	}
	return "", nil
}

// ParseConfig parses and validates the config without touching the
// filesystem.
func ParseConfig(data []byte) (*Config, error) {
	var cfg Config
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (cfg *Config) validate() error {
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:8470"
	}
	if cfg.Headscale.URL == "" {
		return errors.New("headscale.url is required")
	}
	if err := checkSecureURL(cfg.Headscale.URL); err != nil {
		return fmt.Errorf("headscale.url: %w", err)
	}
	// API keys (with full headscale admin access) are not supported since
	// v0.4.0, so that the service cannot be upgraded into one that still
	// holds an admin key: such configs fail until moved to an OAuth client.
	for _, removed := range []struct{ option, value string }{
		{"api_key", cfg.Headscale.InlineAPIKey},
		{"api_key_file", cfg.Headscale.APIKeyFile},
		{"api_key_env", cfg.Headscale.APIKeyEnv},
	} {
		if removed.value != "" {
			return fmt.Errorf("headscale.%s is no longer supported: headscale-sts >= v0.4.0 authenticates as an OAuth client (headscale >= 0.30); create one with `headscale api oauth-clients create auth_keys --tags <the rules' tags>` and set headscale.client_secret_file (see the README)", removed.option)
		}
	}
	switch {
	case cfg.Headscale.ClientSecretFile == "" && cfg.Headscale.ClientSecretEnv == "":
		return errors.New("one of headscale.client_secret_file and headscale.client_secret_env must be set")
	case cfg.Headscale.ClientSecretFile != "" && cfg.Headscale.ClientSecretEnv != "":
		return errors.New("only one of headscale.client_secret_file and headscale.client_secret_env must be set")
	}
	if len(cfg.Trusts) == 0 {
		return errors.New("at least one trust is required")
	}
	for i, trust := range cfg.Trusts {
		if trust.Issuer == "" {
			return fmt.Errorf("trusts[%d]: issuer is required", i)
		}
		if err := checkSecureURL(trust.Issuer); err != nil {
			return fmt.Errorf("trusts[%d]: issuer: %w", i, err)
		}
		if trust.Audience == "" {
			return fmt.Errorf("trusts[%d]: audience is required", i)
		}
		if trust.ClientID != "" && !validClientID(trust.ClientID) {
			return fmt.Errorf("trusts[%d]: client_id %q may only hold letters, digits, '.', '_' and '-'", i, trust.ClientID)
		}
		if len(trust.Rules) == 0 {
			return fmt.Errorf("trusts[%d]: at least one rule is required", i)
		}
		for j, rule := range trust.Rules {
			// An empty match set would match any token from the issuer;
			// require an explicit claim pin.
			if len(rule.Match) == 0 {
				return fmt.Errorf("trusts[%d].rules[%d]: at least one match claim is required", i, j)
			}
			// Only tagged keys are supported (a key must be tagged or
			// user-owned, and this service has no notion of users).
			if len(rule.Tags) == 0 {
				return fmt.Errorf("trusts[%d].rules[%d]: at least one tag is required", i, j)
			}
			for _, tag := range rule.Tags {
				if !strings.HasPrefix(tag, "tag:") {
					return fmt.Errorf("trusts[%d].rules[%d]: tag %q must start with \"tag:\"", i, j, tag)
				}
			}
			if rule.Key.Expiry < 0 {
				return fmt.Errorf("trusts[%d].rules[%d]: key.expiry must not be negative", i, j)
			}
			// headscale's v2 API refuses longer lifetimes.
			if rule.Key.expiry() > maxKeyExpiry {
				return fmt.Errorf("trusts[%d].rules[%d]: key.expiry must be at most 90 days (2160h)", i, j)
			}
		}
	}
	return nil
}

// validClientID reports whether id is a client ID the Tailscale client
// sends as it is written: it cuts a client ID at the first '?', and the ID
// travels in a form and in logs.
func validClientID(id string) bool {
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.', r == '_', r == '-':
		default:
			return false
		}
	}
	return id != ""
}

// checkSecureURL checks that rawURL is an https URL, or an http URL to a
// loopback address (a local headscale, or an issuer in tests). Plain http to
// a remote host would expose the headscale credential, or let a network attacker
// substitute an issuer's signing keys.
func checkSecureURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return err
	}
	if u.Host == "" {
		return fmt.Errorf("%q is not an absolute URL", rawURL)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if isLoopback(u.Hostname()) {
			return nil
		}
		return fmt.Errorf("%q must use https (http is only allowed for loopback addresses)", rawURL)
	default:
		return fmt.Errorf("%q must be an https URL", rawURL)
	}
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// secureRedirects is an http.Client CheckRedirect function that refuses
// redirects to URLs that checkSecureURL rejects.
func secureRedirects(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	if err := checkSecureURL(req.URL.String()); err != nil {
		return fmt.Errorf("refusing redirect: %w", err)
	}
	return nil
}
