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
	Rules    []Rule `yaml:"rules"`
}

type HeadscaleConfig struct {
	URL        string `yaml:"url"`
	APIKeyFile string `yaml:"api_key_file"`
	APIKeyEnv  string `yaml:"api_key_env"`
	// InlineAPIKey is the removed api_key option. It is still parsed so
	// that configs using it get a helpful error instead of an unknown
	// field error.
	InlineAPIKey string `yaml:"api_key"`

	// APIKey is resolved from api_key_file or api_key_env by LoadConfig.
	APIKey string `yaml:"-"`
}

type Config struct {
	Listen    string          `yaml:"listen"`
	Headscale HeadscaleConfig `yaml:"headscale"`
	Trusts    []Trust         `yaml:"trusts"`
}

// LoadConfig parses the config file and resolves api_key_file or api_key_env
// into the API key.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg, err := ParseConfig(data)
	if err != nil {
		return nil, err
	}
	switch {
	case cfg.Headscale.APIKeyFile != "":
		// Environment variables are expanded so that the config can refer
		// to e.g. ${CREDENTIALS_DIRECTORY}/apikey when the key is passed
		// with systemd's LoadCredential=.
		key, err := os.ReadFile(os.ExpandEnv(cfg.Headscale.APIKeyFile))
		if err != nil {
			return nil, fmt.Errorf("reading api_key_file: %w", err)
		}
		cfg.Headscale.APIKey = strings.TrimSpace(string(key))
		if cfg.Headscale.APIKey == "" {
			return nil, fmt.Errorf("api_key_file %s is empty", cfg.Headscale.APIKeyFile)
		}
	case cfg.Headscale.APIKeyEnv != "":
		cfg.Headscale.APIKey = strings.TrimSpace(os.Getenv(cfg.Headscale.APIKeyEnv))
		if cfg.Headscale.APIKey == "" {
			return nil, fmt.Errorf("api_key_env: environment variable %s is unset or empty", cfg.Headscale.APIKeyEnv)
		}
	}
	return cfg, nil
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
	// The API key grants full headscale admin access; keep it out of the
	// config file, which gets copied, shared and versioned (and which older
	// versions of the Makefile installed world-readable).
	if cfg.Headscale.InlineAPIKey != "" {
		return errors.New("headscale.api_key is no longer supported since it stores the API key in the config file; use headscale.api_key_file or headscale.api_key_env")
	}
	if cfg.Headscale.APIKeyFile == "" && cfg.Headscale.APIKeyEnv == "" {
		return errors.New("one of headscale.api_key_file and headscale.api_key_env is required")
	}
	if cfg.Headscale.APIKeyFile != "" && cfg.Headscale.APIKeyEnv != "" {
		return errors.New("only one of headscale.api_key_file and headscale.api_key_env may be set")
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
		}
	}
	return nil
}

// checkSecureURL checks that rawURL is an https URL, or an http URL to a
// loopback address (a local headscale, or an issuer in tests). Plain http to
// a remote host would expose the headscale API key, or let a network attacker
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
