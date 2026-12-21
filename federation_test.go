package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

// federationSetup serves headscale-sts with a trust for client ID "ci" and
// a fake issuer.
type federationSetup struct {
	issuer *fakeIssuer
	hs     *fakeHeadscale
	srv    *Server
	url    string
}

func newFederationSetup(t *testing.T, key KeyParams) *federationSetup {
	t.Helper()
	issuer := newFakeIssuer(t)
	trusts := []Trust{
		{
			Issuer: issuer.server.URL, Audience: "aud", ClientID: "ci",
			Rules: []Rule{{Match: map[string]string{"repository": "Org/Repo"}, Tags: []string{"tag:ci", "tag:other"}, Key: key}},
		},
		// Reachable only through /sts/authkey.
		{
			Issuer: issuer.server.URL, Audience: "aud",
			Rules: []Rule{{Match: map[string]string{"repository": "Plain/Repo"}, Tags: []string{"tag:plain"}}},
		},
		{
			Issuer: issuer.server.URL, Audience: "aud", ClientID: "deploy",
			Rules: []Rule{{Match: map[string]string{"repository": "Deploy/Repo"}, Tags: []string{"tag:deploy"}}},
		},
	}
	hs := &fakeHeadscale{key: "hskey-auth-abc"}
	srv := newTestServer(NewOIDCVerifier(trusts), hs)
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	return &federationSetup{issuer: issuer, hs: hs, srv: srv, url: ts.URL}
}

func (f *federationSetup) idToken(t *testing.T, repo string) string {
	return f.issuer.sign(t, map[string]any{"aud": "aud", "sub": "repo:" + repo, "repository": repo})
}

// exchange exchanges an ID token as the Tailscale client does
// (tailscale.com/feature/identityfederation).
func (f *federationSetup) exchange(clientID, idToken string) (string, error) {
	token, err := (&oauth2.Config{
		Endpoint: oauth2.Endpoint{
			TokenURL:  f.url + "/api/v2/oauth/token-exchange",
			AuthStyle: oauth2.AuthStyleInParams,
		},
	}).Exchange(context.Background(), "",
		oauth2.SetAuthURLParam("client_id", clientID),
		oauth2.SetAuthURLParam("jwt", idToken))
	if err != nil {
		return "", err
	}
	return token.AccessToken, nil
}

type createdKey struct {
	ID      string    `json:"id"`
	Key     string    `json:"key"`
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires"`
}

// createKey creates a key as the Tailscale client does
// (tailscale.com/client/tailscale.Client.CreateKey): the access token as the
// Basic user name, tailnet "-".
func (f *federationSetup) createKey(t *testing.T, accessToken string, body string) (int, string, createdKey) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, f.url+"/api/v2/tailnet/-/keys", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth(accessToken, "")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var key createdKey
	if resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(b, &key); err != nil {
			t.Fatalf("parsing key response %s: %v", b, err)
		}
	}
	return resp.StatusCode, string(b), key
}

func keyBody(tags string, ephemeral, reusable bool, expirySeconds int) string {
	b, _ := json.Marshal(map[string]any{
		"capabilities": map[string]any{"devices": map[string]any{"create": map[string]any{
			"reusable": reusable, "ephemeral": ephemeral, "preauthorized": false, "tags": strings.Fields(tags),
		}}},
		"expirySeconds": expirySeconds,
	})
	return string(b)
}

func oauthErrorCode(err error) string {
	var re *oauth2.RetrieveError
	if errors.As(err, &re) {
		return re.ErrorCode
	}
	return ""
}

func TestFederationLogin(t *testing.T) {
	f := newFederationSetup(t, KeyParams{})
	// The Tailscale client keeps ?ephemeral=... to itself; another client
	// may send it.
	for _, clientID := range []string{"ci", "ci?ephemeral=false"} {
		accessToken, err := f.exchange(clientID, f.idToken(t, "Org/Repo"))
		if err != nil {
			t.Fatalf("exchange with %q: %v", clientID, err)
		}
		status, body, key := f.createKey(t, accessToken, keyBody("tag:ci", true, false, 0))
		if status != http.StatusOK {
			t.Fatalf("create key: %d %s", status, body)
		}
		if key.Key != "hskey-auth-abc" {
			t.Errorf("key = %q", key.Key)
		}
		if got := key.Expires.Sub(key.Created); got != 5*time.Minute {
			t.Errorf("expires - created = %v", got)
		}
		if key.ID != "7" {
			t.Errorf("id = %q", key.ID)
		}
		if len(f.hs.tags) != 1 || f.hs.tags[0] != "tag:ci" || !f.hs.ephemeral || f.hs.reusable || f.hs.expiry != 5*time.Minute {
			t.Errorf("headscale got tags %v, ephemeral %v, reusable %v, expiry %v", f.hs.tags, f.hs.ephemeral, f.hs.reusable, f.hs.expiry)
		}

		// An access token creates one key.
		if status, body, _ := f.createKey(t, accessToken, keyBody("tag:ci", true, false, 0)); status != http.StatusUnauthorized {
			t.Errorf("second key: %d %s", status, body)
		}
	}
}

func TestFederationExchangeRefused(t *testing.T) {
	f := newFederationSetup(t, KeyParams{})
	cases := []struct {
		name, clientID, token, code string
	}{
		{"unknown client ID", "nope", f.idToken(t, "Org/Repo"), "invalid_client"},
		{"no rule", "ci", f.idToken(t, "Evil/Repo"), "invalid_grant"},
		{"rule of another client ID", "deploy", f.idToken(t, "Org/Repo"), "invalid_grant"},
		{"rule without a client ID", "ci", f.idToken(t, "Plain/Repo"), "invalid_grant"},
		{"wrong audience", "ci", f.issuer.sign(t, map[string]any{"aud": "other", "repository": "Org/Repo"}), "invalid_grant"},
		{"not a token", "ci", "garbage", "invalid_grant"},
		{"no token", "ci", "", "invalid_request"},
		{"no client ID", "", f.idToken(t, "Org/Repo"), "invalid_request"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := f.exchange(tc.clientID, tc.token)
			if code := oauthErrorCode(err); code != tc.code {
				t.Errorf("error code = %q, want %q (%v)", code, tc.code, err)
			}
		})
	}
	if f.hs.calls != 0 {
		t.Errorf("headscale called %d times", f.hs.calls)
	}
}

// The key is reported as headscale reports it, not as of the answer: a slow
// headscale does not lengthen the lifetime the caller is told of.
func TestFederationKeyTimes(t *testing.T) {
	f := newFederationSetup(t, KeyParams{Expiry: Duration(time.Minute)})
	f.hs.created = time.Now().Add(-30 * time.Second).Truncate(time.Second)
	accessToken, err := f.exchange("ci", f.idToken(t, "Org/Repo"))
	if err != nil {
		t.Fatal(err)
	}
	status, body, key := f.createKey(t, accessToken, keyBody("tag:ci", true, false, 0))
	if status != http.StatusOK {
		t.Fatalf("status = %d: %s", status, body)
	}
	if !key.Created.Equal(f.hs.created) || !key.Expires.Equal(f.hs.created.Add(time.Minute)) {
		t.Errorf("created %v, expires %v; headscale created it at %v", key.Created, key.Expires, f.hs.created)
	}
}

// An ID token is used once, whether exchanged or on /sts/authkey.
func TestFederationReplay(t *testing.T) {
	f := newFederationSetup(t, KeyParams{})
	idToken := f.idToken(t, "Org/Repo")
	if _, err := f.exchange("ci", idToken); err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if _, err := f.exchange("ci", idToken); oauthErrorCode(err) != "invalid_grant" {
		t.Errorf("second exchange: %v", err)
	}
	if w := request(t, f.srv, http.MethodPost, "/sts/authkey", idToken); w.Code != http.StatusUnauthorized {
		t.Errorf("/sts/authkey after exchange: %d", w.Code)
	}

	idToken = f.idToken(t, "Org/Repo")
	if w := request(t, f.srv, http.MethodPost, "/sts/authkey", idToken); w.Code != http.StatusOK {
		t.Fatalf("/sts/authkey: %d %s", w.Code, w.Body)
	}
	if _, err := f.exchange("ci", idToken); oauthErrorCode(err) != "invalid_grant" {
		t.Errorf("exchange after /sts/authkey: %v", err)
	}
}

func TestFederationKeyLimits(t *testing.T) {
	cases := []struct {
		name      string
		rule      KeyParams
		body      string
		status    int
		ephemeral bool
		reusable  bool
		expiry    time.Duration
	}{
		{"tags within the rule", KeyParams{}, keyBody("tag:ci tag:other", true, false, 0), http.StatusOK, true, false, 5 * time.Minute},
		{"tag outside the rule", KeyParams{}, keyBody("tag:ci tag:admin", true, false, 0), http.StatusForbidden, false, false, 0},
		{"no tags", KeyParams{}, keyBody("", true, false, 0), http.StatusBadRequest, false, false, 0},
		{"client asks for ephemeral", KeyParams{}, keyBody("tag:ci", true, false, 0), http.StatusOK, true, false, 5 * time.Minute},
		{"client asks for persistent", KeyParams{}, keyBody("tag:ci", false, false, 0), http.StatusOK, false, false, 5 * time.Minute},
		{"rule makes the key ephemeral", KeyParams{Ephemeral: new(true)}, keyBody("tag:ci", false, false, 0), http.StatusOK, true, false, 5 * time.Minute},
		{"rule false lets the client choose", KeyParams{Ephemeral: new(false)}, keyBody("tag:ci", true, false, 0), http.StatusOK, true, false, 5 * time.Minute},
		{"reusable refused", KeyParams{}, keyBody("tag:ci", true, true, 0), http.StatusForbidden, false, false, 0},
		{"reusable allowed", KeyParams{Reusable: new(true)}, keyBody("tag:ci", true, true, 0), http.StatusOK, true, true, 5 * time.Minute},
		{"shorter expiry", KeyParams{}, keyBody("tag:ci", true, false, 60), http.StatusOK, true, false, time.Minute},
		{"longer expiry capped", KeyParams{}, keyBody("tag:ci", true, false, 3600), http.StatusOK, true, false, 5 * time.Minute},
		{"negative expiry", KeyParams{}, keyBody("tag:ci", true, false, -1), http.StatusBadRequest, false, false, 0},
		{"OAuth client", KeyParams{}, `{"keyType":"client","scopes":["all"],"tags":["tag:ci"]}`, http.StatusBadRequest, false, false, 0},
		{"not JSON", KeyParams{}, `{`, http.StatusBadRequest, false, false, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFederationSetup(t, tc.rule)
			accessToken, err := f.exchange("ci", f.idToken(t, "Org/Repo"))
			if err != nil {
				t.Fatalf("exchange: %v", err)
			}
			status, body, _ := f.createKey(t, accessToken, tc.body)
			if status != tc.status {
				t.Fatalf("status = %d, want %d: %s", status, tc.status, body)
			}
			if status != http.StatusOK {
				if f.hs.calls != 0 {
					t.Errorf("headscale called")
				}
				// A refused request uses up the access token too.
				if status, body, _ := f.createKey(t, accessToken, keyBody("tag:ci", true, false, 0)); status != http.StatusUnauthorized {
					t.Errorf("retry: %d %s", status, body)
				}
				return
			}
			if f.hs.ephemeral != tc.ephemeral || f.hs.reusable != tc.reusable || f.hs.expiry != tc.expiry {
				t.Errorf("headscale got ephemeral %v, reusable %v, expiry %v", f.hs.ephemeral, f.hs.reusable, f.hs.expiry)
			}
		})
	}
}

func TestFederationAccessToken(t *testing.T) {
	f := newFederationSetup(t, KeyParams{})
	body := keyBody("tag:ci", true, false, 0)
	t.Run("missing or unknown", func(t *testing.T) {
		for _, token := range []string{"", "hssts-unknown"} {
			if status, resp, _ := f.createKey(t, token, body); status != http.StatusUnauthorized {
				t.Errorf("token %q: %d %s", token, status, resp)
			}
		}
	})
	t.Run("bearer", func(t *testing.T) {
		accessToken, err := f.exchange("ci", f.idToken(t, "Org/Repo"))
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/v2/tailnet/-/keys", bytes.NewReader([]byte(body)))
		req.Header.Set("Authorization", "Bearer "+accessToken)
		w := httptest.NewRecorder()
		f.srv.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Errorf("status = %d: %s", w.Code, w.Body)
		}
	})
	t.Run("expired", func(t *testing.T) {
		accessToken, err := f.exchange("ci", f.idToken(t, "Org/Repo"))
		if err != nil {
			t.Fatal(err)
		}
		f.srv.grants.now = func() time.Time { return time.Now().Add(accessTokenTTL) }
		defer func() { f.srv.grants.now = time.Now }()
		if status, resp, _ := f.createKey(t, accessToken, body); status != http.StatusUnauthorized {
			t.Errorf("status = %d: %s", status, resp)
		}
	})
	// headscale may have created a key before its answer was lost, so the
	// access token is used up.
	t.Run("headscale error", func(t *testing.T) {
		accessToken, err := f.exchange("ci", f.idToken(t, "Org/Repo"))
		if err != nil {
			t.Fatal(err)
		}
		f.hs.err = errors.New("api down")
		status, _, _ := f.createKey(t, accessToken, body)
		f.hs.err = nil
		if status != http.StatusBadGateway {
			t.Fatalf("status = %d", status)
		}
		if status, _, _ := f.createKey(t, accessToken, body); status != http.StatusUnauthorized {
			t.Errorf("retry: %d", status)
		}
	})
}

func TestParseConfigClientID(t *testing.T) {
	config := func(clientID string) string {
		return `
headscale: {url: http://127.0.0.1:8080, client_secret_env: E}
trusts:
  - issuer: https://i
    audience: a
    client_id: "` + clientID + `"
    rules: [{match: {r: v}, tags: [tag:ci]}]
`
	}
	cfg, err := ParseConfig([]byte(config("github-ci.v1_x")))
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	if cfg.Trusts[0].ClientID != "github-ci.v1_x" {
		t.Errorf("ClientID = %q", cfg.Trusts[0].ClientID)
	}
	for _, bad := range []string{"ci?x=y", "c i", "ci/x", "ci&x"} {
		if _, err := ParseConfig([]byte(config(bad))); err == nil || !strings.Contains(err.Error(), "client_id") {
			t.Errorf("client_id %q: err = %v", bad, err)
		}
	}
}
