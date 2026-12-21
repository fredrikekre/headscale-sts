package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// HeadscaleClient mints preauth keys.
type HeadscaleClient interface {
	CreatePreAuthKey(ctx context.Context, tags []string, ephemeral, reusable bool, expiry time.Duration) (PreAuthKey, error)
}

// PreAuthKey is a preauth key headscale created.
type PreAuthKey struct {
	ID         string
	Key        string
	Created    time.Time
	Expiration time.Time
}

// NewHeadscaleClient returns a client that authenticates to headscale as
// an OAuth client with the client secret.
func NewHeadscaleClient(cfg HeadscaleConfig) HeadscaleClient {
	return &oauthClient{
		baseURL: strings.TrimRight(cfg.URL, "/"),
		secret:  cfg.ClientSecret,
		client:  &http.Client{Timeout: 10 * time.Second, CheckRedirect: noRedirects},
		now:     time.Now,
	}
}

// noRedirects is the CheckRedirect function of the headscale client. The
// requests carry the credential (the access token in a header, the client
// secret in the body, which Go resends on a 307 or 308), and neither the
// token exchange nor key creation is ever redirected, so no redirect is
// followed, not even to the same origin.
func noRedirects(req *http.Request, via []*http.Request) error {
	return fmt.Errorf("headscale redirected to %s; redirects are not followed", req.URL.Redacted())
}

// oauthClient mints keys through headscale's Tailscale-compatible v2 API
// (headscale >= 0.30) as an OAuth client: it trades the client secret for
// short-lived access tokens, limited to the auth_keys scope and the
// client's tags, so that a leaked secret cannot be used to administer
// headscale.
type oauthClient struct {
	baseURL string
	secret  string
	client  *http.Client
	now     func() time.Time

	// mu guards the fields below.
	mu      sync.Mutex
	token   string
	refresh time.Time
	// inflight is the token fetch in progress, shared by concurrent
	// requests; failed is the last fetch if it failed less than
	// tokenRetryInterval ago, whose error requests get instead of fetching
	// again.
	inflight *tokenFetch
	failed   *tokenFetch
}

// tokenFetch is a fetch of an access token; token and err are set when
// done is closed.
type tokenFetch struct {
	done  chan struct{}
	at    time.Time
	token string
	err   error
}

// tokenRefreshMargin is how long before its expiry an access token is
// replaced, so that it does not expire while a request is in flight.
// headscale's access tokens are valid for an hour.
const tokenRefreshMargin = 5 * time.Minute

// tokenRetryInterval is how long requests get the error of a failed token
// fetch before another fetch is made, so that a failing headscale (or a
// revoked client) is not asked for a token by every request.
const tokenRetryInterval = time.Second

// accessToken returns the cached access token, or fetches a new one.
// Concurrent callers share one fetch, which is not tied to any caller's
// context (the HTTP client has a timeout); each caller waits for it until
// its own context is done.
func (c *oauthClient) accessToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	now := c.now()
	if c.token != "" && now.Before(c.refresh) {
		token := c.token
		c.mu.Unlock()
		return token, nil
	}
	if c.failed != nil && now.Sub(c.failed.at) < tokenRetryInterval {
		err := c.failed.err
		c.mu.Unlock()
		return "", err
	}
	f := c.inflight
	if f == nil {
		f = &tokenFetch{done: make(chan struct{}), at: now}
		c.inflight = f
		c.token = ""
		go c.fetchToken(f)
	}
	c.mu.Unlock()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case <-f.done:
		return f.token, f.err
	}
}

// fetchToken trades the client secret for an access token, caches it and
// completes f.
func (c *oauthClient) fetchToken(f *tokenFetch) {
	token, lifetime, err := c.requestToken()
	c.mu.Lock()
	if err == nil {
		// A token that lives for less than twice the margin is replaced
		// halfway through its lifetime.
		c.token = token
		c.refresh = f.at.Add(lifetime - min(tokenRefreshMargin, lifetime/2))
		c.failed = nil
	} else {
		c.failed = f
	}
	c.inflight = nil
	f.token, f.err = token, err
	c.mu.Unlock()
	close(f.done)
}

// requestToken requests an access token, and returns it with its lifetime.
func (c *oauthClient) requestToken() (string, time.Duration, error) {
	// Only the auth_keys scope is needed: if the client was given more,
	// the token is still limited to it.
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_secret": {c.secret},
		"scope":         {"auth_keys"},
	}
	status, body, err := post(context.Background(), c.client, c.baseURL+"/api/v2/oauth/token",
		"application/x-www-form-urlencoded", "", []byte(form.Encode()))
	if err != nil {
		return "", 0, err
	}
	if status.code != http.StatusOK {
		return "", 0, fmt.Errorf("fetching access token: %w", status.err(body))
	}
	var parsed struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", 0, fmt.Errorf("parsing access token response: %w", err)
	}
	if parsed.AccessToken == "" {
		return "", 0, fmt.Errorf("access token response contained no token")
	}
	// Clamped so that a bogus expires_in cannot overflow the duration.
	lifetime := time.Duration(min(max(parsed.ExpiresIn, 0), int64(24*time.Hour/time.Second))) * time.Second
	return parsed.AccessToken, lifetime, nil
}

// forgetToken drops the cached access token if it is still token.
func (c *oauthClient) forgetToken(token string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token == token {
		c.token = ""
	}
}

func (c *oauthClient) CreatePreAuthKey(ctx context.Context, tags []string, ephemeral, reusable bool, expiry time.Duration) (PreAuthKey, error) {
	// headscale counts expirySeconds in whole seconds and takes 0 to mean 90
	// days, so round up, to at least a second.
	expirySeconds := max(1, int64(math.Ceil(expiry.Seconds())))
	requested := c.now().UTC()
	reqBody, err := json.Marshal(map[string]any{
		"capabilities": map[string]any{
			"devices": map[string]any{
				"create": map[string]any{
					"reusable":  reusable,
					"ephemeral": ephemeral,
					"tags":      tags,
				},
			},
		},
		"expirySeconds": expirySeconds,
		"description":   "headscale-sts",
	})
	if err != nil {
		return PreAuthKey{}, err
	}
	for attempt := 1; ; attempt++ {
		token, err := c.accessToken(ctx)
		if err != nil {
			return PreAuthKey{}, err
		}
		status, body, err := post(ctx, c.client, c.baseURL+"/api/v2/tailnet/-/keys", "application/json", token, reqBody)
		if err != nil {
			return PreAuthKey{}, err
		}
		// headscale refuses an access token that is no longer valid (e.g.
		// revoked along with its client) before creating anything, so it is
		// safe to retry once with a new one.
		if status.code == http.StatusUnauthorized && attempt == 1 {
			c.forgetToken(token)
			continue
		}
		if status.code != http.StatusOK {
			return PreAuthKey{}, status.err(body)
		}
		var parsed struct {
			ID      string    `json:"id"`
			Key     string    `json:"key"`
			Created time.Time `json:"created"`
			Expires time.Time `json:"expires"`
		}
		if err := json.Unmarshal(body, &parsed); err != nil {
			return PreAuthKey{}, fmt.Errorf("parsing headscale response: %w", err)
		}
		if parsed.Key == "" {
			return PreAuthKey{}, fmt.Errorf("headscale response contained no key")
		}
		// What headscale says, if it says it, else what was asked for.
		key := PreAuthKey{ID: parsed.ID, Key: parsed.Key, Created: parsed.Created, Expiration: parsed.Expires}
		if key.Created.IsZero() {
			key.Created = requested
		}
		if key.Expiration.IsZero() {
			key.Expiration = requested.Add(time.Duration(expirySeconds) * time.Second)
		}
		return key, nil
	}
}

// httpStatus is the status of a headscale response.
type httpStatus struct {
	code int
	text string
}

// err describes a failed headscale response with the given body.
func (s httpStatus) err(body []byte) error {
	if msg := errorMessage(body); msg != "" {
		return fmt.Errorf("headscale returned %s: %.200q", s.text, msg)
	}
	return fmt.Errorf("headscale returned %s", s.text)
}

// post sends body to rawURL, with bearer as the bearer token unless it is
// empty, and returns the response status and (size-limited) body.
func post(ctx context.Context, client *http.Client, rawURL, contentType, bearer string, body []byte) (httpStatus, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(body))
	if err != nil {
		return httpStatus{}, nil, err
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	req.Header.Set("Content-Type", contentType)

	resp, err := client.Do(req)
	if err != nil {
		return httpStatus{}, nil, fmt.Errorf("headscale request: %w", err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return httpStatus{}, nil, fmt.Errorf("reading headscale response: %w", err)
	}
	return httpStatus{code: resp.StatusCode, text: resp.Status}, respBody, nil
}

// errorMessage returns the message of a headscale error response: the
// message of {"message": "..."} (the v1 and v2 APIs), or the
// error_description, or else the error, of an OAuth error response. The
// rest of the body, or a body of another form (e.g. from a proxy), is not
// logged.
func errorMessage(body []byte) string {
	var e struct {
		Message          string `json:"message"`
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	if json.Unmarshal(body, &e) != nil {
		return ""
	}
	switch {
	case e.Message != "":
		return e.Message
	case e.ErrorDescription != "":
		return e.ErrorDescription
	}
	return e.Error
}
