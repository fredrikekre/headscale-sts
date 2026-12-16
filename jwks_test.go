package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
)

// Keys that go-jose cannot parse, or that are not for signing.
const (
	x25519EncKey  = `{"kty":"OKP","crv":"X25519","use":"enc","x":"hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo"}`
	unknownKtyKey = `{"kty":"FOO","use":"sig","kid":"foo"}`
)

func rsaKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func jwkJSON(t *testing.T, key jose.JSONWebKey) string {
	t.Helper()
	b, err := json.Marshal(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func signRS256(t *testing.T, key *rsa.PrivateKey, kid string) string {
	t.Helper()
	opts := &jose.SignerOptions{}
	if kid != "" {
		opts = opts.WithHeader(jose.HeaderKey("kid"), kid)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, opts)
	if err != nil {
		t.Fatal(err)
	}
	jws, err := signer.Sign([]byte(`{"sub":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// keySetServing returns a key set backed by a server that serves the given
// JWKS keys (JSON objects).
func keySetServing(t *testing.T, keys ...string) *cachedKeySet {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"keys":[` + strings.Join(keys, ",") + `]}`))
	}))
	t.Cleanup(srv.Close)
	return newCachedKeySet(srv.URL, srv.Client())
}

func TestJWKSSkipsUnusableKeys(t *testing.T) {
	key := rsaKey(t)
	encKey := rsaKey(t)
	ks := keySetServing(t,
		x25519EncKey,
		unknownKtyKey,
		jwkJSON(t, jose.JSONWebKey{Key: &encKey.PublicKey, KeyID: "enc", Use: "enc"}),
		jwkJSON(t, jose.JSONWebKey{Key: &key.PublicKey, KeyID: "sig", Algorithm: "RS256", Use: "sig"}),
	)
	if _, err := ks.VerifySignature(context.Background(), signRS256(t, key, "sig")); err != nil {
		t.Fatalf("supported key in mixed set: %v", err)
	}
	if len(ks.keys) != 1 || ks.keys[0].KeyID != "sig" {
		t.Errorf("keys = %v", ks.keys)
	}
	// A key that is not for signing is not used, even if the signature
	// would verify with it.
	if _, err := ks.VerifySignature(context.Background(), signRS256(t, encKey, "")); err == nil {
		t.Error("signature verified with an encryption key")
	}
}

func TestJWKSWithoutUsableKeys(t *testing.T) {
	key := rsaKey(t)
	ks := keySetServing(t,
		x25519EncKey,
		unknownKtyKey,
		jwkJSON(t, jose.JSONWebKey{Key: &key.PublicKey, Use: "enc"}),
	)
	_, err := ks.VerifySignature(context.Background(), signRS256(t, key, ""))
	if err == nil || !strings.Contains(err.Error(), "no usable signing keys") {
		t.Fatalf("err = %v", err)
	}
}

func TestJWKSKeyAlgorithm(t *testing.T) {
	key := rsaKey(t)
	token := signRS256(t, key, "k")
	for alg, ok := range map[string]bool{"": true, "RS256": true, "PS256": false, "RS384": false} {
		ks := keySetServing(t, jwkJSON(t, jose.JSONWebKey{Key: &key.PublicKey, KeyID: "k", Algorithm: alg, Use: "sig"}))
		if _, err := ks.VerifySignature(context.Background(), token); (err == nil) != ok {
			t.Errorf("RS256 token, key declared for %q: err = %v", alg, err)
		}
	}
}
