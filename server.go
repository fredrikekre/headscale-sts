package main

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
)

type Server struct {
	verifier  TokenVerifier
	headscale HeadscaleClient
	replay    *replayGuard
	grants    *grantStore
	mux       *http.ServeMux
}

func NewServer(verifier TokenVerifier, headscale HeadscaleClient) *Server {
	s := &Server{
		verifier:  verifier,
		headscale: headscale,
		replay:    newReplayGuard(time.Now()),
		grants:    newGrantStore(),
		mux:       http.NewServeMux(),
	}
	// Registered both with and without the /sts prefix so that it works
	// whether or not the reverse proxy strips the prefix.
	s.mux.HandleFunc("POST /sts/authkey", s.handleAuthKey)
	s.mux.HandleFunc("POST /authkey", s.handleAuthKey)
	s.mux.HandleFunc("GET /sts/healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	// Workload identity federation (federation.go), at the paths of the
	// Tailscale API: the Tailscale client sends these requests to its login
	// server.
	s.mux.HandleFunc("POST /api/v2/oauth/token-exchange", s.handleTokenExchange)
	s.mux.HandleFunc("POST /api/v2/tailnet/{tailnet}/keys", s.handleCreateKey)
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write([]byte("ok\n"))
}

func (s *Server) handleAuthKey(w http.ResponseWriter, r *http.Request) {
	// The response carries a preauth key; no proxy or client may cache it.
	w.Header().Set("Cache-Control", "no-store")
	rawToken, ok := bearerToken(r)
	if !ok {
		http.Error(w, "missing or invalid bearer token", http.StatusUnauthorized)
		return
	}

	claims, trust, err := s.verifier.Verify(r.Context(), rawToken, "")
	if err != nil {
		slog.Warn("token rejected", "error", err)
		http.Error(w, "token verification failed", http.StatusUnauthorized)
		return
	}

	rule := matchRule(trust.Rules, claims)
	if rule == nil {
		slog.Warn("no rule matched", "issuer", trust.Issuer, "sub", claims["sub"])
		http.Error(w, "no rule matched", http.StatusForbidden)
		return
	}

	// Each token mints at most one key. The jti is claimed before minting
	// so concurrent requests with the same token cannot both succeed. Keep
	// it claimed on errors too: headscale may have created a key even if
	// its response was lost.
	id, err := s.replay.claim(claims)
	if err != nil {
		slog.Warn("token rejected", "issuer", trust.Issuer, "sub", claims["sub"], "jti", claims["jti"], "error", err)
		http.Error(w, "token rejected", http.StatusUnauthorized)
		return
	}

	key, err := s.headscale.CreatePreAuthKey(
		r.Context(), rule.Tags, rule.Key.ephemeral(), rule.Key.reusable(), rule.Key.expiry(),
	)
	if err != nil {
		slog.Error("minting key failed", "issuer", trust.Issuer, "sub", claims["sub"], "jti", id.jti, "error", err)
		http.Error(w, "minting key failed", http.StatusBadGateway)
		return
	}

	slog.Info("minted key", "issuer", trust.Issuer, "sub", claims["sub"], "jti", id.jti,
		"tags", strings.Join(rule.Tags, ","), "expiry", rule.Key.expiry())
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write([]byte(key.Key))
}

// maxTokenSize bounds the size of bearer tokens; OIDC tokens are typically
// 1-2 KiB.
const maxTokenSize = 16 << 10

func bearerToken(r *http.Request) (string, bool) {
	auth := r.Header.Get("Authorization")
	if len(auth) > maxTokenSize {
		return "", false
	}
	const prefix = "Bearer "
	if len(auth) <= len(prefix) || !strings.EqualFold(auth[:len(prefix)], prefix) {
		return "", false
	}
	return strings.TrimSpace(auth[len(prefix):]), true
}

// replayGuard rejects tokens that have already been used to mint a key. Used
// tokens, identified by iss and jti (jti is only unique per issuer), are kept
// in memory until the token expires. The state is per process, so only a
// single instance of the service may run against a headscale server.
//
// The set is lost on restart, so tokens that may have been used before the
// guard was created are rejected: a token that the guard accepts at time t has
// iat <= t+clockSkew, so requiring iat >= started+clockSkew for any token
// accepted after a restart rejects every token accepted before it.
type replayGuard struct {
	started time.Time
	now     func() time.Time

	mu   sync.Mutex
	seen map[tokenID]time.Time // -> token expiry
}

// clockSkew is the tolerated amount by which an issuer's clock may be ahead
// of the local clock. It is also the time after startup during which tokens
// are rejected (see replayGuard).
const clockSkew = 5 * time.Second

type tokenID struct {
	iss, jti string
}

func newReplayGuard(started time.Time) *replayGuard {
	return &replayGuard{started: started, now: time.Now, seen: make(map[tokenID]time.Time)}
}

// claim records the token as used and returns its ID, or returns an error if
// the token has no jti, was issued before the guard was created (or in the
// future), has expired, or has already been used.
func (g *replayGuard) claim(claims map[string]any) (tokenID, error) {
	iss, _ := claims["iss"].(string)
	jti, _ := claims["jti"].(string)
	if iss == "" || jti == "" {
		return tokenID{}, errors.New("token has no iss or jti")
	}
	iat, ok := claimTime(claims["iat"])
	if !ok {
		return tokenID{}, errors.New("token has no iat")
	}
	exp, ok := claimTime(claims["exp"])
	if !ok {
		return tokenID{}, errors.New("token has no exp")
	}
	id := tokenID{iss: iss, jti: jti}

	g.mu.Lock()
	defer g.mu.Unlock()
	// Read the clock under the lock: with a time read before waiting for
	// the lock, another request could prune this token's entry using a
	// later time while this one still considers the token unexpired.
	now := g.now()
	// Keep the full startup time: truncating it would admit tokens used
	// before a restart in the same second.
	if iat.Before(g.started.Add(clockSkew)) {
		return tokenID{}, errors.New("token issued before service start")
	}
	if iat.After(now.Add(clockSkew)) {
		return tokenID{}, errors.New("token issued in the future")
	}
	// The verifier checked exp too, but at an earlier time: the token may
	// have expired since, and its entry may have been pruned.
	if !now.Before(exp) {
		return tokenID{}, errors.New("token expired")
	}
	for seen, e := range g.seen {
		if !now.Before(e) {
			delete(g.seen, seen)
		}
	}
	if _, used := g.seen[id]; used {
		return tokenID{}, errors.New("token already used")
	}
	g.seen[id] = exp
	return id, nil
}

// claimTime parses a NumericDate claim (seconds since the epoch).
func claimTime(v any) (time.Time, bool) {
	var sec float64
	switch val := v.(type) {
	case json.Number:
		if i, err := val.Int64(); err == nil {
			return time.Unix(i, 0), true
		}
		f, err := val.Float64()
		if err != nil {
			return time.Time{}, false
		}
		sec = f
	case float64:
		sec = val
	default:
		return time.Time{}, false
	}
	// A NumericDate may have a fractional part; truncate it.
	return time.Unix(int64(sec), 0), true
}
