package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// jwksMinRefreshInterval bounds how often a key set is fetched from the
// issuer. Unknown key IDs trigger a refresh (that is how signing key rotation
// is picked up), and anyone can send a token with an unknown key ID, so
// without a bound every such request would cause a request to the issuer.
const jwksMinRefreshInterval = 10 * time.Second

// signingAlgs are the asymmetric signature algorithms accepted for tokens,
// further restricted to those an issuer advertises in its discovery document.
var signingAlgs = []jose.SignatureAlgorithm{
	jose.RS256, jose.RS384, jose.RS512,
	jose.ES256, jose.ES384, jose.ES512,
	jose.PS256, jose.PS384, jose.PS512,
	jose.EdDSA,
}

// issuerAlgs returns the algorithms of signingAlgs that the issuer advertises,
// defaulting to RS256 (the one algorithm OIDC requires) if it advertises none.
func issuerAlgs(advertised []string) []string {
	if len(advertised) == 0 {
		return []string{string(jose.RS256)}
	}
	var algs []string
	for _, a := range advertised {
		for _, s := range signingAlgs {
			if a == string(s) {
				algs = append(algs, a)
			}
		}
	}
	return algs
}

// cachedKeySet is an oidc.KeySet that verifies signatures with the issuer's
// JWKS, which it caches and refreshes when a token's key is not found, at
// most once per minInterval.
type cachedKeySet struct {
	url         string
	client      *http.Client
	minInterval time.Duration

	mu          sync.Mutex
	keys        []jose.JSONWebKey
	lastAttempt time.Time
	lastErr     error
	inflight    chan struct{} // closed when the current fetch completes
}

func newCachedKeySet(url string, client *http.Client) *cachedKeySet {
	return &cachedKeySet{url: url, client: client, minInterval: jwksMinRefreshInterval}
}

func (k *cachedKeySet) VerifySignature(ctx context.Context, jwt string) ([]byte, error) {
	jws, err := jose.ParseSignedCompact(jwt, signingAlgs)
	if err != nil {
		return nil, fmt.Errorf("malformed jwt: %w", err)
	}
	if len(jws.Signatures) != 1 {
		return nil, errors.New("token must have exactly one signature")
	}

	k.mu.Lock()
	keys := k.keys
	k.mu.Unlock()
	if payload, ok := verifyWithKeys(jws, keys); ok {
		return payload, nil
	}
	keys, err = k.refresh(ctx)
	if err != nil {
		return nil, err
	}
	if payload, ok := verifyWithKeys(jws, keys); ok {
		return payload, nil
	}
	return nil, errors.New("no matching key verified the signature")
}

// verifyWithKeys verifies the (single) signature of jws with the keys that
// match its key ID, if it has one, and that are declared for its algorithm,
// if they declare one (RFC 8725 section 3.1).
func verifyWithKeys(jws *jose.JSONWebSignature, keys []jose.JSONWebKey) ([]byte, bool) {
	header := jws.Signatures[0].Header
	for i := range keys {
		if header.KeyID != "" && keys[i].KeyID != header.KeyID {
			continue
		}
		if keys[i].Algorithm != "" && keys[i].Algorithm != header.Algorithm {
			continue
		}
		if payload, err := jws.Verify(&keys[i]); err == nil {
			return payload, true
		}
	}
	return nil, false
}

// refresh fetches the key set unless it was fetched less than minInterval
// ago, and returns the current keys. Concurrent callers share one fetch.
func (k *cachedKeySet) refresh(ctx context.Context) ([]jose.JSONWebKey, error) {
	k.mu.Lock()
	if k.inflight == nil {
		if !k.lastAttempt.IsZero() && time.Since(k.lastAttempt) < k.minInterval {
			keys, err := k.keys, k.lastErr
			k.mu.Unlock()
			return keys, err
		}
		k.lastAttempt = time.Now()
		done := make(chan struct{})
		k.inflight = done
		// The fetch is shared, so it is not tied to this caller's context;
		// the client has a timeout.
		go func() {
			keys, err := k.fetch()
			k.mu.Lock()
			if err == nil {
				k.keys = keys
			}
			k.lastErr = err
			k.inflight = nil
			k.mu.Unlock()
			close(done)
		}()
	}
	done := k.inflight
	k.mu.Unlock()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-done:
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.keys, k.lastErr
}

func (k *cachedKeySet) fetch() ([]jose.JSONWebKey, error) {
	resp, err := k.client.Get(k.url)
	if err != nil {
		return nil, fmt.Errorf("fetching keys: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("fetching keys: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetching keys: %s", resp.Status)
	}
	return parseKeys(body)
}

// parseKeys parses a JWKS and returns its signing keys. Keys are parsed one by
// one, and keys that are not for signing or cannot be parsed (e.g. key types
// that go-jose does not support) are skipped (RFC 7517 section 5), so that
// they do not make the whole set unusable.
func parseKeys(body []byte) ([]jose.JSONWebKey, error) {
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, fmt.Errorf("parsing keys: %w", err)
	}
	var keys []jose.JSONWebKey
	for _, raw := range set.Keys {
		var key jose.JSONWebKey
		if err := key.UnmarshalJSON(raw); err != nil {
			continue
		}
		if key.Use != "" && key.Use != "sig" {
			continue
		}
		if !key.IsPublic() {
			continue
		}
		keys = append(keys, key)
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("parsing keys: no usable signing keys in %d keys", len(set.Keys))
	}
	return keys, nil
}
