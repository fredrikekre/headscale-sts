package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeOAuthHeadscale serves headscale's OAuth token and key endpoints.
type fakeOAuthHeadscale struct {
	t *testing.T

	mu sync.Mutex
	// tokens issued, in order; refused tokens are rejected with 401 by the
	// keys endpoint.
	tokens  []string
	refused map[string]bool
	// keyBodies are the bodies of the key requests.
	keyBodies []map[string]any
	keyAuth   []string

	// tokenStatus and tokenBody, if set, replace the token response.
	tokenStatus int
	tokenBody   string
	expiresIn   int
}

func newFakeOAuthHeadscale(t *testing.T) (*fakeOAuthHeadscale, *httptest.Server) {
	f := &fakeOAuthHeadscale{t: t, refused: map[string]bool{}, expiresIn: 3600}
	ts := httptest.NewServer(f)
	t.Cleanup(ts.Close)
	return f, ts
}

func (f *fakeOAuthHeadscale) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/api/v2/oauth/token":
		if ct := r.Header.Get("Content-Type"); ct != "application/x-www-form-urlencoded" {
			f.t.Errorf("token request Content-Type = %q", ct)
		}
		if err := r.ParseForm(); err != nil {
			f.t.Errorf("parsing token request: %v", err)
		}
		for k, want := range map[string]string{
			"grant_type":    "client_credentials",
			"client_secret": "hskey-client-id-secret",
			"scope":         "auth_keys",
		} {
			if got := r.PostForm.Get(k); got != want {
				f.t.Errorf("token request %s = %q, want %q", k, got, want)
			}
		}
		if f.tokenStatus != 0 {
			w.WriteHeader(f.tokenStatus)
			io.WriteString(w, f.tokenBody)
			return
		}
		token := fmt.Sprintf("hskey-oauthtok-%d", len(f.tokens)+1)
		f.tokens = append(f.tokens, token)
		json.NewEncoder(w).Encode(map[string]any{
			"access_token": token,
			"token_type":   "Bearer",
			"expires_in":   f.expiresIn,
			"scope":        "auth_keys",
		})
	case r.Method == http.MethodPost && r.URL.Path == "/api/v2/tailnet/-/keys":
		auth := r.Header.Get("Authorization")
		f.keyAuth = append(f.keyAuth, auth)
		token, _ := strings.CutPrefix(auth, "Bearer ")
		if f.refused[token] {
			w.WriteHeader(http.StatusUnauthorized)
			io.WriteString(w, `{"message":"invalid access token","status":401}`)
			return
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			f.t.Errorf("parsing key request: %v", err)
		}
		f.keyBodies = append(f.keyBodies, body)
		io.WriteString(w, `{"id":"1","keyType":"auth","key":"hskey-auth-abc"}`)
	default:
		f.t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		http.NotFound(w, r)
	}
}

func newTestOAuthClient(url string, now *time.Time) *oauthClient {
	c := NewHeadscaleClient(HeadscaleConfig{URL: url, ClientSecret: "hskey-client-id-secret"}).(*oauthClient)
	c.now = func() time.Time { return *now }
	return c
}

func TestOAuthClient(t *testing.T) {
	f, ts := newFakeOAuthHeadscale(t)
	now := time.Now()
	c := newTestOAuthClient(ts.URL+"/", &now)

	key, err := c.CreatePreAuthKey(context.Background(), []string{"tag:ci"}, true, false, 5*time.Minute)
	if err != nil {
		t.Fatalf("CreatePreAuthKey: %v", err)
	}
	if key.Key != "hskey-auth-abc" || key.ID != "1" {
		t.Errorf("key = %+v", key)
	}
	// Without times in the answer, the key is reported as requested.
	if !key.Created.Equal(now.UTC()) || !key.Expiration.Equal(now.UTC().Add(5*time.Minute)) {
		t.Errorf("created %v, expiration %v; requested at %v", key.Created, key.Expiration, now)
	}
	if f.keyAuth[0] != "Bearer hskey-oauthtok-1" {
		t.Errorf("Authorization = %q", f.keyAuth[0])
	}
	body := f.keyBodies[0]
	create := body["capabilities"].(map[string]any)["devices"].(map[string]any)["create"].(map[string]any)
	if create["ephemeral"] != true || create["reusable"] != false {
		t.Errorf("create = %v", create)
	}
	if tags, _ := create["tags"].([]any); len(tags) != 1 || tags[0] != "tag:ci" {
		t.Errorf("tags = %v", create["tags"])
	}
	if body["expirySeconds"] != float64(300) {
		t.Errorf("expirySeconds = %v", body["expirySeconds"])
	}

	// The access token is reused until shortly before it expires.
	now = now.Add(time.Hour - tokenRefreshMargin - time.Second)
	if _, err := c.CreatePreAuthKey(context.Background(), []string{"tag:ci"}, true, false, time.Minute); err != nil {
		t.Fatalf("second CreatePreAuthKey: %v", err)
	}
	if len(f.tokens) != 1 {
		t.Errorf("tokens fetched = %d, want 1", len(f.tokens))
	}
	now = now.Add(time.Second)
	if _, err := c.CreatePreAuthKey(context.Background(), []string{"tag:ci"}, true, false, time.Minute); err != nil {
		t.Fatalf("third CreatePreAuthKey: %v", err)
	}
	if len(f.tokens) != 2 || f.keyAuth[2] != "Bearer hskey-oauthtok-2" {
		t.Errorf("tokens = %v, key requests sent %v", f.tokens, f.keyAuth)
	}
}

// A token that lives for less than twice the refresh margin is replaced
// halfway through its lifetime.
func TestOAuthClientShortLivedToken(t *testing.T) {
	f, ts := newFakeOAuthHeadscale(t)
	f.expiresIn = 60
	now := time.Now()
	c := newTestOAuthClient(ts.URL, &now)
	for _, step := range []time.Duration{0, 29 * time.Second, time.Second} {
		now = now.Add(step)
		if _, err := c.CreatePreAuthKey(context.Background(), []string{"tag:ci"}, true, false, time.Minute); err != nil {
			t.Fatalf("CreatePreAuthKey: %v", err)
		}
	}
	if len(f.tokens) != 2 {
		t.Errorf("tokens fetched = %d, want 2", len(f.tokens))
	}
}

func TestOAuthClientExpiryRounding(t *testing.T) {
	for expiry, want := range map[time.Duration]float64{
		time.Millisecond:        1,
		1500 * time.Millisecond: 2,
		time.Hour:               3600,
	} {
		f, ts := newFakeOAuthHeadscale(t)
		now := time.Now()
		c := newTestOAuthClient(ts.URL, &now)
		if _, err := c.CreatePreAuthKey(context.Background(), []string{"tag:ci"}, true, false, expiry); err != nil {
			t.Fatalf("CreatePreAuthKey: %v", err)
		}
		if got := f.keyBodies[0]["expirySeconds"]; got != want {
			t.Errorf("expiry %v: expirySeconds = %v, want %v", expiry, got, want)
		}
	}
}

// A refused access token (e.g. revoked) is replaced, once.
func TestOAuthClientRefusedToken(t *testing.T) {
	f, ts := newFakeOAuthHeadscale(t)
	now := time.Now()
	c := newTestOAuthClient(ts.URL, &now)
	f.refused["hskey-oauthtok-1"] = true
	key, err := c.CreatePreAuthKey(context.Background(), []string{"tag:ci"}, true, false, time.Minute)
	if err != nil {
		t.Fatalf("CreatePreAuthKey: %v", err)
	}
	if key.Key != "hskey-auth-abc" || len(f.tokens) != 2 || len(f.keyAuth) != 2 {
		t.Errorf("key = %q, tokens = %v, key requests = %v", key, f.tokens, f.keyAuth)
	}

	// Not more than once per key.
	f.refused["hskey-oauthtok-2"] = true
	f.refused["hskey-oauthtok-3"] = true
	f.refused["hskey-oauthtok-4"] = true
	_, err = c.CreatePreAuthKey(context.Background(), []string{"tag:ci"}, true, false, time.Minute)
	if err == nil || !strings.Contains(err.Error(), "invalid access token") {
		t.Fatalf("err = %v", err)
	}
	if len(f.tokens) != 3 || len(f.keyAuth) != 4 {
		t.Errorf("tokens = %v, key requests = %v", f.tokens, f.keyAuth)
	}
}

func TestOAuthClientErrors(t *testing.T) {
	t.Run("token refused", func(t *testing.T) {
		f, ts := newFakeOAuthHeadscale(t)
		f.tokenStatus = http.StatusUnauthorized
		f.tokenBody = `{"error":"invalid_client","error_description":"invalid client credentials"}`
		now := time.Now()
		c := newTestOAuthClient(ts.URL, &now)
		_, err := c.CreatePreAuthKey(context.Background(), []string{"tag:ci"}, true, false, time.Minute)
		if err == nil || !strings.Contains(err.Error(), `"invalid client credentials"`) {
			t.Fatalf("err = %v", err)
		}
		if len(f.keyAuth) != 0 {
			t.Errorf("key requests sent without a token: %v", f.keyAuth)
		}
	})
	t.Run("token response without token", func(t *testing.T) {
		f, ts := newFakeOAuthHeadscale(t)
		f.tokenStatus = http.StatusOK
		f.tokenBody = `{"token_type":"Bearer"}`
		now := time.Now()
		c := newTestOAuthClient(ts.URL, &now)
		if _, err := c.CreatePreAuthKey(context.Background(), []string{"tag:ci"}, true, false, time.Minute); err == nil {
			t.Fatal("expected error")
		}
	})
	t.Run("key refused", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/v2/oauth/token" {
				io.WriteString(w, `{"access_token":"t","expires_in":3600}`)
				return
			}
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, `{"message":"tags [tag:other] are invalid or not permitted","status":403}`)
		}))
		defer ts.Close()
		now := time.Now()
		c := newTestOAuthClient(ts.URL, &now)
		_, err := c.CreatePreAuthKey(context.Background(), []string{"tag:other"}, true, false, time.Minute)
		if err == nil || !strings.Contains(err.Error(), "not permitted") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("error message", func(t *testing.T) {
		for body, want := range map[string]string{
			`{"code":3,"message":"invalid tag"}`:   `"invalid tag"`,
			"<html>proxy page with details</html>": "",
		} {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/v2/oauth/token" {
					io.WriteString(w, `{"access_token":"t","expires_in":3600}`)
					return
				}
				w.WriteHeader(http.StatusBadRequest)
				io.WriteString(w, body)
			}))
			now := time.Now()
			c := newTestOAuthClient(ts.URL, &now)
			_, err := c.CreatePreAuthKey(context.Background(), []string{"tag:x"}, true, false, time.Minute)
			ts.Close()
			if err == nil {
				t.Fatal("expected error")
			}
			if want != "" && !strings.Contains(err.Error(), want) {
				t.Errorf("error %q does not contain %s", err, want)
			}
			if want == "" && strings.Contains(err.Error(), "details") {
				t.Errorf("error %q contains the response body", err)
			}
		}
	})
	t.Run("empty key in response", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/v2/oauth/token" {
				io.WriteString(w, `{"access_token":"t","expires_in":3600}`)
				return
			}
			io.WriteString(w, `{"id":"1","keyType":"auth"}`)
		}))
		defer ts.Close()
		now := time.Now()
		c := newTestOAuthClient(ts.URL, &now)
		if _, err := c.CreatePreAuthKey(context.Background(), []string{"tag:ci"}, true, false, time.Minute); err == nil {
			t.Fatal("expected error")
		}
	})
}

// Concurrent requests share one access token.
func TestOAuthClientConcurrent(t *testing.T) {
	f, ts := newFakeOAuthHeadscale(t)
	c := NewHeadscaleClient(HeadscaleConfig{URL: ts.URL, ClientSecret: "hskey-client-id-secret"})
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			if _, err := c.CreatePreAuthKey(context.Background(), []string{"tag:ci"}, true, false, time.Minute); err != nil {
				t.Errorf("CreatePreAuthKey: %v", err)
			}
		})
	}
	wg.Wait()
	if len(f.tokens) != 1 {
		t.Errorf("tokens fetched = %d, want 1", len(f.tokens))
	}
}

// The client follows no redirects: the client secret would be resent in
// the body, and the access token in the header, to wherever headscale (or
// something in front of it) redirects.
func TestHeadscaleClientNoRedirects(t *testing.T) {
	var leaked []string
	var leakedMu sync.Mutex
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		leakedMu.Lock()
		leaked = append(leaked, r.Header.Get("Authorization")+" "+string(body))
		leakedMu.Unlock()
		io.WriteString(w, `{"access_token":"t","expires_in":3600}`)
	}))
	defer elsewhere.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	// Redirect the token request, and with a token in the cache, the key
	// request.
	now := time.Now()
	c := newTestOAuthClient(redirector.URL, &now)
	for range 2 {
		_, err := c.CreatePreAuthKey(context.Background(), []string{"tag:ci"}, true, false, time.Minute)
		if err == nil || !strings.Contains(err.Error(), "redirects are not followed") {
			t.Errorf("err = %v", err)
		}
		c.token, c.refresh = "hskey-oauthtok-1", now.Add(time.Hour)
	}
	if len(leaked) != 0 {
		t.Errorf("requests followed the redirect: %q", leaked)
	}
}

// A caller waiting for a token fetch returns when its context is done,
// while the fetch carries on for the others.
func TestOAuthClientCanceledWaiter(t *testing.T) {
	release := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v2/oauth/token" {
			<-release
			io.WriteString(w, `{"access_token":"t","expires_in":3600}`)
			return
		}
		io.WriteString(w, `{"key":"hskey-auth-abc"}`)
	}))
	defer ts.Close()
	defer close(release)
	c := NewHeadscaleClient(HeadscaleConfig{URL: ts.URL, ClientSecret: "s"})

	waiting := make(chan error, 1)
	go func() {
		_, err := c.CreatePreAuthKey(context.Background(), []string{"tag:ci"}, true, false, time.Minute)
		waiting <- err
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := c.CreatePreAuthKey(ctx, []string{"tag:ci"}, true, false, time.Minute); err != context.DeadlineExceeded {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("canceled caller returned after %v", d)
	}
	release <- struct{}{}
	if err := <-waiting; err != nil {
		t.Errorf("other caller: %v", err)
	}
}

// Concurrent callers share a failed fetch, and its error is returned for
// tokenRetryInterval before headscale is asked again.
func TestOAuthClientFailedFetch(t *testing.T) {
	f, ts := newFakeOAuthHeadscale(t)
	f.tokenStatus = http.StatusServiceUnavailable
	f.tokenBody = `{"message":"unavailable"}`
	var tokenRequests int
	var mu sync.Mutex
	counted := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v2/oauth/token" {
			mu.Lock()
			tokenRequests++
			mu.Unlock()
			time.Sleep(20 * time.Millisecond)
		}
		ts.Config.Handler.ServeHTTP(w, r)
	}))
	defer counted.Close()
	now := time.Now()
	c := newTestOAuthClient(counted.URL, &now)

	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			_, err := c.CreatePreAuthKey(context.Background(), []string{"tag:ci"}, true, false, time.Minute)
			if err == nil || !strings.Contains(err.Error(), "unavailable") {
				t.Errorf("err = %v", err)
			}
		})
	}
	wg.Wait()
	if tokenRequests != 1 {
		t.Errorf("token requests = %d, want 1", tokenRequests)
	}

	f.mu.Lock()
	f.tokenStatus = 0
	f.mu.Unlock()
	if _, err := c.CreatePreAuthKey(context.Background(), []string{"tag:ci"}, true, false, time.Minute); err == nil {
		t.Error("expected the cached error within tokenRetryInterval")
	}
	now = now.Add(tokenRetryInterval)
	if _, err := c.CreatePreAuthKey(context.Background(), []string{"tag:ci"}, true, false, time.Minute); err != nil {
		t.Errorf("after tokenRetryInterval: %v", err)
	}
	if tokenRequests != 2 {
		t.Errorf("token requests = %d, want 2", tokenRequests)
	}
}

// The key is reported as headscale reports it, however long headscale took.
func TestOAuthClientKeyMetadata(t *testing.T) {
	created := time.Date(2026, 12, 21, 12, 0, 0, 123456789, time.UTC)
	expires := created.Add(time.Minute).Truncate(time.Second)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v2/oauth/token" {
			io.WriteString(w, `{"access_token":"t","expires_in":3600}`)
			return
		}
		io.WriteString(w, `{"id":"42","keyType":"auth","key":"hskey-auth-abc",`+
			`"created":"`+created.Format(time.RFC3339Nano)+`","expires":"`+expires.Format(time.RFC3339)+`"}`)
	}))
	defer ts.Close()
	now := time.Now()
	c := newTestOAuthClient(ts.URL, &now)
	key, err := c.CreatePreAuthKey(context.Background(), []string{"tag:ci"}, true, false, time.Minute)
	if err != nil {
		t.Fatalf("CreatePreAuthKey: %v", err)
	}
	if key.ID != "42" || !key.Created.Equal(created) || !key.Expiration.Equal(expires) {
		t.Errorf("key = %+v", key)
	}
}
