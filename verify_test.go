package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// fakeIssuer is an OIDC issuer served from httptest: discovery document,
// JWKS, and token signing.
type fakeIssuer struct {
	server    *httptest.Server
	jwksCalls atomic.Int32

	mu     sync.Mutex
	key    *rsa.PrivateKey
	kid    string
	signer jose.Signer
}

func newFakeIssuer(t *testing.T) *fakeIssuer {
	t.Helper()
	f := &fakeIssuer{}
	f.rotate(t, "")

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                f.server.URL,
			"jwks_uri":                              f.server.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		f.jwksCalls.Add(1)
		f.mu.Lock()
		defer f.mu.Unlock()
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{
			Keys: []jose.JSONWebKey{{Key: &f.key.PublicKey, KeyID: f.kid, Algorithm: "RS256", Use: "sig"}},
		})
	})
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

// rotate replaces the signing key (and the published JWKS) with a new key
// with the given key ID.
func (f *fakeIssuer) rotate(t *testing.T, kid string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	opts := &jose.SignerOptions{}
	if kid != "" {
		opts = opts.WithHeader(jose.HeaderKey("kid"), kid)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, opts)
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.key, f.kid, f.signer = key, kid, signer
}

// sign creates a signed token with the given claims, filling in
// iss/exp/iat/jti unless already present.
func (f *fakeIssuer) sign(t *testing.T, claims map[string]any) string {
	t.Helper()
	full := map[string]any{
		"iss": f.server.URL,
		"iat": time.Now().Unix(),
		"exp": time.Now().Add(time.Hour).Unix(),
		"jti": rand.Text(),
	}
	for k, v := range claims {
		full[k] = v
	}
	payload, err := json.Marshal(full)
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	signer := f.signer
	f.mu.Unlock()
	jws, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func githubClaims(audience string) map[string]any {
	return map[string]any{
		"aud":        audience,
		"sub":        "repo:Org/Repo:ref:refs/heads/master",
		"repository": "Org/Repo",
		"ref":        "refs/heads/master",
	}
}

func TestVerifyValidToken(t *testing.T) {
	issuer := newFakeIssuer(t)
	const audience = "https://headscale.example.org/sts"
	v := NewOIDCVerifier([]Trust{{
		Issuer:   issuer.server.URL,
		Audience: audience,
		Rules:    []Rule{{Match: map[string]string{"repository": "Org/Repo"}, Tags: []string{"tag:ci"}}},
	}})

	claims, trust, err := v.Verify(context.Background(), issuer.sign(t, githubClaims(audience)), "")
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if trust.Issuer != issuer.server.URL {
		t.Errorf("trust.Issuer = %q", trust.Issuer)
	}
	if claims["repository"] != "Org/Repo" {
		t.Errorf("claims = %v", claims)
	}
}

func TestVerifyRejections(t *testing.T) {
	issuer := newFakeIssuer(t)
	other := newFakeIssuer(t)
	const audience = "https://headscale.example.org/sts"
	v := NewOIDCVerifier([]Trust{{
		Issuer:   issuer.server.URL,
		Audience: audience,
		Rules:    []Rule{{Match: map[string]string{"repository": "Org/Repo"}, Tags: []string{"tag:ci"}}},
	}})
	ctx := context.Background()

	t.Run("wrong audience", func(t *testing.T) {
		token := issuer.sign(t, githubClaims("https://something-else.example.org"))
		if _, _, err := v.Verify(ctx, token, ""); err == nil {
			t.Fatal("expected audience error")
		}
	})

	t.Run("expired token", func(t *testing.T) {
		claims := githubClaims(audience)
		claims["exp"] = time.Now().Add(-time.Hour).Unix()
		if _, _, err := v.Verify(ctx, issuer.sign(t, claims), ""); err == nil {
			t.Fatal("expected expiry error")
		}
	})

	t.Run("untrusted issuer", func(t *testing.T) {
		claims := githubClaims(audience)
		claims["iss"] = other.server.URL
		if _, _, err := v.Verify(ctx, other.sign(t, claims), ""); err == nil {
			t.Fatal("expected untrusted issuer error")
		}
	})

	t.Run("wrong signing key", func(t *testing.T) {
		// Token claims issuer.server.URL as iss but is signed by other's key.
		claims := githubClaims(audience)
		claims["iss"] = issuer.server.URL
		if _, _, err := v.Verify(ctx, other.sign(t, claims), ""); err == nil {
			t.Fatal("expected signature error")
		}
	})

	t.Run("garbage token", func(t *testing.T) {
		if _, _, err := v.Verify(ctx, "not-a-token", ""); err == nil {
			t.Fatal("expected parse error")
		}
	})
}

func TestMatchRule(t *testing.T) {
	rules := []Rule{
		{Match: map[string]string{"repository": "Org/Repo", "ref": "refs/heads/master"}, Tags: []string{"tag:master"}},
		{Match: map[string]string{"repository": "Org/Repo"}, Tags: []string{"tag:any-ref"}},
	}
	cases := []struct {
		name     string
		claims   map[string]any
		wantTags string
	}{
		{"first rule wins", map[string]any{"repository": "Org/Repo", "ref": "refs/heads/master"}, "tag:master"},
		{"fallthrough to second", map[string]any{"repository": "Org/Repo", "ref": "refs/heads/dev"}, "tag:any-ref"},
		{"no match", map[string]any{"repository": "Other/Repo"}, ""},
		{"missing claim", map[string]any{"ref": "refs/heads/master"}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rule := matchRule(rules, tc.claims)
			if tc.wantTags == "" {
				if rule != nil {
					t.Fatalf("expected no match, got %v", rule.Tags)
				}
				return
			}
			if rule == nil {
				t.Fatal("expected match, got nil")
			}
			if rule.Tags[0] != tc.wantTags {
				t.Errorf("matched %v, want %v", rule.Tags[0], tc.wantTags)
			}
		})
	}
}

func TestClaimStringScalars(t *testing.T) {
	cases := []struct {
		in   any
		want string
	}{
		{"str", "str"},
		{"", ""},
		{true, "true"},
		{false, "false"},
		{float64(42), "42"},
		{float64(1.5), "1.5"},
		{json.Number("7"), "7"},
	}
	for _, tc := range cases {
		if got, ok := claimString(tc.in); !ok || got != tc.want {
			t.Errorf("claimString(%v) = (%q, %t), want (%q, true)", tc.in, got, ok, tc.want)
		}
	}
}

func TestRuleRejectsNonScalarClaims(t *testing.T) {
	rule := &Rule{Match: map[string]string{"claim": ""}}
	for _, value := range []any{nil, []any{}, []any{"x"}, map[string]any{}, map[string]any{"x": "y"}} {
		if ruleMatches(rule, map[string]any{"claim": value}) {
			t.Errorf("non-scalar %#v matched empty string", value)
		}
	}
	if ruleMatches(rule, map[string]any{}) {
		t.Error("missing claim matched empty string")
	}
	if !ruleMatches(rule, map[string]any{"claim": ""}) {
		t.Error("empty string claim did not match")
	}
}

func TestUnverifiedIssuer(t *testing.T) {
	issuer := newFakeIssuer(t)
	token := issuer.sign(t, map[string]any{"aud": "a"})
	iss, err := unverifiedIssuer(token)
	if err != nil {
		t.Fatal(err)
	}
	if iss != issuer.server.URL {
		t.Errorf("issuer = %q, want %q", iss, issuer.server.URL)
	}
	for _, bad := range []string{"", "a.b", "a.!!!.c", fmt.Sprintf("a.%s.c", "e30")} { // e30 = {}
		if _, err := unverifiedIssuer(bad); err == nil {
			t.Errorf("unverifiedIssuer(%q): expected error", bad)
		}
	}
}

func TestDiscoveryIsolationAndCancellation(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer slow.Close()
	defer close(release)
	good := newFakeIssuer(t)
	v := NewOIDCVerifier(nil).(*oidcVerifier)
	if _, err := v.provider(context.Background(), good.server.URL); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := v.provider(ctx, slow.URL); done <- err }()
	<-started
	cancel()
	select {
	case err := <-done:
		if err != context.Canceled {
			t.Fatalf("canceled discovery waiter: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("discovery waiter ignored cancellation")
	}
	healthyCtx, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	if _, err := v.provider(healthyCtx, good.server.URL); err != nil {
		t.Fatalf("cached issuer blocked: %v", err)
	}
	other := newFakeIssuer(t)
	if _, err := v.provider(healthyCtx, other.server.URL); err != nil {
		t.Fatalf("new issuer blocked: %v", err)
	}
}

func TestDiscoveryFailureBackoff(t *testing.T) {
	var calls atomic.Int32
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer issuer.Close()
	v := NewOIDCVerifier(nil).(*oidcVerifier)
	for range 3 {
		if _, err := v.provider(context.Background(), issuer.URL); err == nil {
			t.Fatal("expected discovery error")
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("failed discovery retried %d times", calls.Load())
	}
	v.mu.Lock()
	v.providers[issuer.URL].retryAfter = time.Now().Add(-time.Second)
	v.mu.Unlock()
	if _, err := v.provider(context.Background(), issuer.URL); err == nil {
		t.Fatal("expected discovery error")
	}
	if calls.Load() != 2 {
		t.Fatalf("discovery not retried after backoff: %d calls", calls.Load())
	}
}

func TestJWKSRefreshRateLimit(t *testing.T) {
	issuer := newFakeIssuer(t)
	issuer.rotate(t, "key-1")
	const audience = "aud"
	v := NewOIDCVerifier([]Trust{{
		Issuer:   issuer.server.URL,
		Audience: audience,
		Rules:    []Rule{{Match: map[string]string{"repository": "Org/Repo"}, Tags: []string{"tag:ci"}}},
	}}).(*oidcVerifier)
	ctx := context.Background()
	if _, _, err := v.Verify(ctx, issuer.sign(t, githubClaims(audience)), ""); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if n := issuer.jwksCalls.Load(); n != 1 {
		t.Fatalf("JWKS fetched %d times, want 1", n)
	}

	// Tokens with unknown key IDs, which anyone can create, do not cause a
	// JWKS fetch each.
	attacker := newFakeIssuer(t)
	for i := range 20 {
		attacker.rotate(t, fmt.Sprintf("unknown-%d", i))
		claims := githubClaims(audience)
		claims["iss"] = issuer.server.URL
		if _, _, err := v.Verify(ctx, attacker.sign(t, claims), ""); err == nil {
			t.Fatal("token signed with unknown key accepted")
		}
	}
	if n := issuer.jwksCalls.Load(); n != 1 {
		t.Fatalf("JWKS fetched %d times, want 1", n)
	}

	// A rotated key is picked up once the refresh interval has passed.
	issuer.rotate(t, "key-2")
	token := issuer.sign(t, githubClaims(audience))
	if _, _, err := v.Verify(ctx, token, ""); err == nil {
		t.Fatal("expected rotated key to be unknown within the refresh interval")
	}
	v.mu.Lock()
	keySet := v.providers[issuer.server.URL].keys.keySet.(*cachedKeySet)
	v.mu.Unlock()
	keySet.mu.Lock()
	keySet.lastAttempt = time.Now().Add(-jwksMinRefreshInterval)
	keySet.mu.Unlock()
	if _, _, err := v.Verify(ctx, token, ""); err != nil {
		t.Fatalf("Verify with rotated key: %v", err)
	}
	if n := issuer.jwksCalls.Load(); n != 2 {
		t.Fatalf("JWKS fetched %d times, want 2", n)
	}
}

func TestIssuerAlgs(t *testing.T) {
	if got := issuerAlgs(nil); len(got) != 1 || got[0] != "RS256" {
		t.Errorf("default algs = %v", got)
	}
	if got := issuerAlgs([]string{"none", "HS256", "ES256", "RS256"}); len(got) != 2 || got[0] != "ES256" || got[1] != "RS256" {
		t.Errorf("algs = %v", got)
	}
}

func TestInsecureJWKSURLRejected(t *testing.T) {
	var issuerURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"issuer":   issuerURL,
			"jwks_uri": "http://keys.example.org/jwks",
		})
	}))
	defer srv.Close()
	issuerURL = srv.URL
	v := NewOIDCVerifier(nil).(*oidcVerifier)
	if _, err := v.provider(context.Background(), issuerURL); err == nil || !strings.Contains(err.Error(), "must use https") {
		t.Fatalf("err = %v", err)
	}
}

func TestInsecureRedirectRejected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://keys.example.org/jwks", http.StatusFound)
	}))
	defer srv.Close()
	client := &http.Client{CheckRedirect: secureRedirects}
	if _, err := client.Get(srv.URL); err == nil || !strings.Contains(err.Error(), "refusing redirect") {
		t.Fatalf("err = %v", err)
	}
}

func TestVerifyLargeNumericClaims(t *testing.T) {
	issuer := newFakeIssuer(t)
	v := NewOIDCVerifier([]Trust{{
		Issuer:   issuer.server.URL,
		Audience: "aud",
		Rules:    []Rule{{Match: map[string]string{"owner_id": "9007199254740993"}, Tags: []string{"tag:ci"}}},
	}})
	// 2^53 + 1 and 2^53 are the same float64.
	for id, match := range map[string]bool{"9007199254740993": true, "9007199254740992": false} {
		claims, trust, err := v.Verify(context.Background(), issuer.sign(t, map[string]any{
			"aud": "aud", "owner_id": json.Number(id),
		}), "")
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if got := matchRule(trust.Rules, claims) != nil; got != match {
			t.Errorf("owner_id %s: matched = %t, want %t", id, got, match)
		}
		// Timestamps are decoded as json.Number too.
		if _, ok := claimTime(claims["iat"]); !ok {
			t.Errorf("iat %#v not parsed", claims["iat"])
		}
	}
}
