package main

// Workload identity federation as the Tailscale client speaks it: `tailscale
// up --client-id <id> --id-token <token>` (or --audience, to fetch the token
// from the platform, as the Tailscale GitHub Action does) exchanges the ID
// token for an access token at <login server>/api/v2/oauth/token-exchange,
// creates an auth key with it at <login server>/api/v2/tailnet/-/keys, and
// logs in with that key. The reverse proxy in front of headscale routes these
// two paths here.

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

// accessTokenTTL is how long an access token from the token exchange is
// valid. The client creates its key right after the exchange.
const accessTokenTTL = 5 * time.Minute

// maxFormSize bounds the bodies of token exchange and key requests.
const maxFormSize = 64 << 10

// grant is what an access token allows: one key, under the rule its ID
// token matched.
type grant struct {
	clientID string
	issuer   string
	sub      any
	jti      string
	rule     *Rule
	expires  time.Time
}

// grantStore holds the access tokens that have not been used yet. Like the
// replay guard, it is per process.
type grantStore struct {
	now func() time.Time

	mu     sync.Mutex
	grants map[string]grant
}

func newGrantStore() *grantStore {
	return &grantStore{now: time.Now, grants: make(map[string]grant)}
}

// issue stores g under a new access token and returns the token.
func (s *grantStore) issue(g grant) string {
	token := "hssts-" + rand.Text()
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for t, other := range s.grants {
		if !now.Before(other.expires) {
			delete(s.grants, t)
		}
	}
	g.expires = now.Add(accessTokenTTL)
	s.grants[token] = g
	return token
}

// take uses up an access token and returns its grant, if it was still
// unused and unexpired.
func (s *grantStore) take(token string) (grant, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.grants[token]
	delete(s.grants, token)
	if !ok || !s.now().Before(g.expires) {
		return grant{}, false
	}
	return g, true
}

// handleTokenExchange exchanges an ID token for an access token, as
// Tailscale's endpoint of the same path: a form with client_id and jwt,
// answered as an OAuth token endpoint. The ID token is verified against the
// trusts with that client_id and used up, as on /sts/authkey. grant_type is
// not read: the Tailscale client sends authorization_code.
func (s *Server) handleTokenExchange(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, maxFormSize)
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "could not parse request body")
		return
	}
	// The Tailscale client cuts the ?ephemeral=... attributes off the
	// client ID before it sends it; another client may not.
	clientID, _, _ := strings.Cut(r.PostForm.Get("client_id"), "?")
	rawToken := r.PostForm.Get("jwt")
	if clientID == "" || rawToken == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "client_id and jwt are required")
		return
	}
	if len(rawToken) > maxTokenSize {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "jwt is too large")
		return
	}

	// Why a token is refused is for the log; the caller learns only that
	// it was.
	claims, trust, err := s.verifier.Verify(r.Context(), rawToken, clientID)
	if errors.Is(err, errUnknownClient) {
		slog.Warn("token exchange refused", "client_id", clientID, "error", err)
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "unknown client_id")
		return
	}
	if err != nil {
		slog.Warn("token exchange refused", "client_id", clientID, "error", err)
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "the ID token was refused")
		return
	}
	rule := matchRule(trust.Rules, claims)
	if rule == nil {
		slog.Warn("token exchange refused: no rule matched", "client_id", clientID, "issuer", trust.Issuer, "sub", claims["sub"])
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "the ID token was refused")
		return
	}
	id, err := s.replay.claim(claims)
	if err != nil {
		slog.Warn("token exchange refused", "client_id", clientID, "issuer", trust.Issuer, "sub", claims["sub"], "jti", claims["jti"], "error", err)
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "the ID token was refused")
		return
	}

	token := s.grants.issue(grant{
		clientID: clientID,
		issuer:   trust.Issuer,
		sub:      claims["sub"],
		jti:      id.jti,
		rule:     rule,
	})
	slog.Info("exchanged token", "client_id", clientID, "issuer", trust.Issuer, "sub", claims["sub"], "jti", id.jti)
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": token,
		"token_type":   "Bearer",
		"expires_in":   int(accessTokenTTL.Seconds()),
	})
}

// keyRequest is the body of a Tailscale API request to create a key.
type keyRequest struct {
	KeyType      string `json:"keyType"`
	Capabilities struct {
		Devices struct {
			Create struct {
				Reusable      bool     `json:"reusable"`
				Ephemeral     bool     `json:"ephemeral"`
				Preauthorized bool     `json:"preauthorized"`
				Tags          []string `json:"tags"`
			} `json:"create"`
		} `json:"devices"`
	} `json:"capabilities"`
	ExpirySeconds int64 `json:"expirySeconds"`
}

// handleCreateKey creates an auth key with an access token from the token
// exchange, as Tailscale's POST /api/v2/tailnet/{tailnet}/keys. The rule the
// ID token matched bounds the key: its tags must be among the rule's, it is
// reusable only if the rule allows that, ephemeral if the client asks for
// it or the rule sets key.ephemeral to true (left out, it does not: the
// client decides, and the Tailscale client asks for ephemeral keys unless
// told otherwise), and it expires no later than the rule says.
// preauthorized is not supported. Each access token is used up by the first
// request that bears it, refused or not.
func (s *Server) handleCreateKey(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	token, ok := accessToken(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "missing access token")
		return
	}
	// Use the token up whatever comes of the request: each access token
	// serves one request. And headscale may create a key even if its answer
	// is lost.
	g, ok := s.grants.take(token)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "invalid or expired access token")
		return
	}

	var req keyRequest
	r.Body = http.MaxBytesReader(w, r.Body, maxFormSize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "could not parse request body")
		return
	}
	create := req.Capabilities.Devices.Create
	rule := g.rule
	switch {
	case req.KeyType != "" && req.KeyType != "auth":
		writeAPIError(w, http.StatusBadRequest, "only auth keys can be created")
		return
	case len(create.Tags) == 0:
		writeAPIError(w, http.StatusBadRequest, "tags are required")
		return
	case req.ExpirySeconds < 0:
		writeAPIError(w, http.StatusBadRequest, "expirySeconds must not be negative")
		return
	}
	for _, tag := range create.Tags {
		if !slices.Contains(rule.Tags, tag) {
			writeAPIError(w, http.StatusForbidden, fmt.Sprintf("tag %q is not permitted; permitted: %s", tag, strings.Join(rule.Tags, ", ")))
			return
		}
	}
	if create.Reusable && !rule.Key.reusable() {
		writeAPIError(w, http.StatusForbidden, "reusable keys are not permitted")
		return
	}
	ephemeral := create.Ephemeral || (rule.Key.Ephemeral != nil && *rule.Key.Ephemeral)
	expiry := rule.Key.expiry()
	if requested := time.Duration(req.ExpirySeconds) * time.Second; requested > 0 && requested < expiry {
		expiry = requested
	}

	key, err := s.headscale.CreatePreAuthKey(r.Context(), create.Tags, ephemeral, create.Reusable, expiry)
	if err != nil {
		slog.Error("minting key failed", "client_id", g.clientID, "issuer", g.issuer, "sub", g.sub, "jti", g.jti, "error", err)
		writeAPIError(w, http.StatusBadGateway, "minting key failed")
		return
	}
	slog.Info("minted key", "client_id", g.clientID, "issuer", g.issuer, "sub", g.sub, "jti", g.jti,
		"tags", strings.Join(create.Tags, ","), "ephemeral", ephemeral, "expiry", expiry)

	writeJSON(w, http.StatusOK, map[string]any{
		"id":      key.ID,
		"key":     key.Key,
		"created": key.Created.UTC(),
		"expires": key.Expiration.UTC(),
		"capabilities": map[string]any{"devices": map[string]any{"create": map[string]any{
			"reusable":      create.Reusable,
			"ephemeral":     ephemeral,
			"preauthorized": false,
			"tags":          create.Tags,
		}}},
	})
}

// accessToken returns the access token of a Tailscale API request: the
// Tailscale client sends it as the user name of HTTP Basic authentication,
// other clients as a bearer token.
func accessToken(r *http.Request) (string, bool) {
	if user, _, ok := r.BasicAuth(); ok {
		return user, user != ""
	}
	return bearerToken(r)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// writeOAuthError answers as an OAuth token endpoint (RFC 6749, 5.2).
func writeOAuthError(w http.ResponseWriter, status int, code, description string) {
	writeJSON(w, status, map[string]string{"error": code, "error_description": description})
}

// writeAPIError answers as the Tailscale API, whose clients read message.
func writeAPIError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]any{"message": message, "status": status})
}
