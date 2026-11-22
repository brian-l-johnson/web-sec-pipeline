// Package auth protects the coordinator's HTTP surface.
//
// Two ways in, both checked by the coordinator itself (nothing is trusted from
// the ingress, so a request that reaches the Service directly is held to the
// same rules):
//
//   - Browsers sign in with OIDC (Authelia). The callback stores the user in a
//     signed, HttpOnly session cookie.
//   - Scripts (the zap-pentest skill, homelab-sec-assessment, CI) send
//     "Authorization: Bearer <token>" with a token from API_TOKENS.
//
// Configuration (environment):
//
//	AUTH_MODE            "enabled" (default) or "disabled" (local dev only)
//	OIDC_ISSUER          e.g. https://auth.apps.blj.wtf
//	OIDC_CLIENT_ID
//	OIDC_CLIENT_SECRET   or OIDC_CLIENT_SECRET_FILE
//	OIDC_REDIRECT_URL    e.g. https://web-coordinator.apps.blj.wtf/auth/callback
//	OIDC_ALLOWED_GROUPS  optional comma list; if set, the user needs one of them
//	SESSION_KEY          or SESSION_KEY_FILE; >= 32 bytes, signs session cookies
//	API_TOKENS           or API_TOKENS_FILE; "name:token" entries separated by
//	                     commas or newlines, tokens >= 32 characters
//	COOKIE_INSECURE      "true" to drop the Secure flag (plain-http local dev)
//
// OIDC and tokens are each optional, but enabled mode needs at least one.
package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	sessionCookie = "wsp_session"
	loginCookie   = "wsp_login"
	sessionTTL    = 12 * time.Hour
	loginTTL      = 10 * time.Minute
	minTokenLen   = 32
	minKeyLen     = 32
)

// Principal is who a request is acting as.
type Principal struct {
	Kind   string   `json:"kind"` // "user" | "token" | "disabled"
	Name   string   `json:"name"`
	Email  string   `json:"email,omitempty"`
	Groups []string `json:"groups,omitempty"`
}

// String is the form used in audit logs.
func (p *Principal) String() string {
	if p == nil {
		return "anonymous"
	}
	return p.Kind + ":" + p.Name
}

type ctxKey struct{}

// PrincipalFrom returns the authenticated principal, or nil.
func PrincipalFrom(ctx context.Context) *Principal {
	p, _ := ctx.Value(ctxKey{}).(*Principal)
	return p
}

// Config is the parsed auth configuration.
type Config struct {
	Disabled      bool
	Issuer        string
	ClientID      string
	ClientSecret  string
	RedirectURL   string
	AllowedGroups []string
	SessionKey    []byte
	Tokens        map[[32]byte]string // sha256(token) -> token name
	CookieSecure  bool
}

// OIDCEnabled reports whether browser sign-in is configured.
func (c Config) OIDCEnabled() bool { return c.Issuer != "" }

// ConfigFromEnv reads and validates the environment.
func ConfigFromEnv() (Config, error) {
	c := Config{CookieSecure: os.Getenv("COOKIE_INSECURE") != "true", Tokens: map[[32]byte]string{}}
	switch mode := strings.ToLower(strings.TrimSpace(os.Getenv("AUTH_MODE"))); mode {
	case "", "enabled":
	case "disabled":
		c.Disabled = true
		return c, nil
	default:
		return c, fmt.Errorf("AUTH_MODE must be enabled or disabled, got %q", mode)
	}

	secret, err := envOrFile("OIDC_CLIENT_SECRET")
	if err != nil {
		return c, err
	}
	c.Issuer = strings.TrimSpace(os.Getenv("OIDC_ISSUER"))
	c.ClientID = strings.TrimSpace(os.Getenv("OIDC_CLIENT_ID"))
	c.ClientSecret = secret
	c.RedirectURL = strings.TrimSpace(os.Getenv("OIDC_REDIRECT_URL"))
	for _, g := range strings.Split(os.Getenv("OIDC_ALLOWED_GROUPS"), ",") {
		if g = strings.TrimSpace(g); g != "" {
			c.AllowedGroups = append(c.AllowedGroups, g)
		}
	}
	if c.OIDCEnabled() {
		if c.ClientID == "" || c.ClientSecret == "" || c.RedirectURL == "" {
			return c, errors.New("OIDC_ISSUER is set, so OIDC_CLIENT_ID, OIDC_CLIENT_SECRET and OIDC_REDIRECT_URL are required")
		}
		key, err := envOrFile("SESSION_KEY")
		if err != nil {
			return c, err
		}
		if len(key) < minKeyLen {
			return c, fmt.Errorf("SESSION_KEY must be at least %d bytes", minKeyLen)
		}
		c.SessionKey = []byte(key)
	}

	tokens, err := envOrFile("API_TOKENS")
	if err != nil {
		return c, err
	}
	if c.Tokens, err = parseTokens(tokens); err != nil {
		return c, err
	}
	if !c.OIDCEnabled() && len(c.Tokens) == 0 {
		return c, errors.New("auth is enabled but neither OIDC_ISSUER nor API_TOKENS is configured " +
			"(set AUTH_MODE=disabled only for local development)")
	}
	return c, nil
}

func parseTokens(spec string) (map[[32]byte]string, error) {
	out := map[[32]byte]string{}
	for _, line := range strings.FieldsFunc(spec, func(r rune) bool { return r == ',' || r == '\n' }) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, tok, ok := strings.Cut(line, ":")
		name, tok = strings.TrimSpace(name), strings.TrimSpace(tok)
		if !ok || name == "" {
			return nil, errors.New(`API_TOKENS entries must be "name:token"`)
		}
		if len(tok) < minTokenLen {
			return nil, fmt.Errorf("API token %q is shorter than %d characters", name, minTokenLen)
		}
		h := sha256.Sum256([]byte(tok))
		if _, dup := out[h]; dup {
			return nil, fmt.Errorf("API token %q duplicates another token", name)
		}
		out[h] = name
	}
	return out, nil
}

func envOrFile(key string) (string, error) {
	if path := os.Getenv(key + "_FILE"); path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("read %s_FILE: %w", key, err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	return strings.TrimSpace(os.Getenv(key)), nil
}

// Authenticator implements the middleware and the /auth/* endpoints.
type Authenticator struct {
	cfg Config

	mu       sync.Mutex
	provider *oidc.Provider // discovered lazily so an Authelia outage doesn't stop startup
	now      func() time.Time
}

// New returns an Authenticator for cfg.
func New(cfg Config) *Authenticator {
	return &Authenticator{cfg: cfg, now: time.Now}
}

// Describe summarizes the configuration for the startup log (no secrets).
func (a *Authenticator) Describe() string {
	if a.cfg.Disabled {
		return "DISABLED — every request is allowed (AUTH_MODE=disabled)"
	}
	parts := []string{fmt.Sprintf("%d API token(s)", len(a.cfg.Tokens))}
	if a.cfg.OIDCEnabled() {
		g := "any user"
		if len(a.cfg.AllowedGroups) > 0 {
			g = "groups " + strings.Join(a.cfg.AllowedGroups, ",")
		}
		parts = append(parts, fmt.Sprintf("OIDC via %s (%s)", a.cfg.Issuer, g))
	} else {
		parts = append(parts, "no browser sign-in (OIDC_ISSUER unset)")
	}
	return strings.Join(parts, ", ")
}

// isPublic lists the routes that need no credentials.
func isPublic(r *http.Request) bool {
	p := r.URL.Path
	return (p == "/health" && r.Method == http.MethodGet) || strings.HasPrefix(p, "/auth/")
}

// wantsRedirect: page navigations get sent to sign-in; API calls get a 401.
func wantsRedirect(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	p := r.URL.Path
	return p == "/" || strings.HasPrefix(p, "/ui/") || strings.HasPrefix(p, "/swagger/")
}

func isUnsafe(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	return true
}

// Middleware authenticates every request except isPublic ones and logs
// state-changing requests with the acting principal.
func (a *Authenticator) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a.cfg.Disabled {
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{},
				&Principal{Kind: "disabled", Name: "anonymous"})))
			return
		}
		if isPublic(r) {
			next.ServeHTTP(w, r)
			return
		}

		var p *Principal
		if h := r.Header.Get("Authorization"); h != "" {
			// An Authorization header is an explicit claim: never fall back to
			// the cookie if it is wrong.
			p = a.tokenPrincipal(h)
			if p == nil {
				writeAuthError(w, http.StatusUnauthorized, "invalid API token")
				return
			}
		} else if c, err := r.Cookie(sessionCookie); err == nil {
			p = a.sessionPrincipal(c.Value)
			if p != nil && isUnsafe(r.Method) && !sameOrigin(r) {
				// Cookie auth is ambient; refuse cross-site state changes.
				writeAuthError(w, http.StatusForbidden, "cross-origin request refused")
				return
			}
		}
		if p == nil {
			if wantsRedirect(r) && a.cfg.OIDCEnabled() {
				http.Redirect(w, r, "/auth/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
				return
			}
			w.Header().Set("WWW-Authenticate", `Bearer realm="web-coordinator"`)
			writeAuthError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		if isUnsafe(r.Method) {
			log.Printf("audit: %s %s %s", p, r.Method, r.URL.Path)
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, p)))
	})
}

func (a *Authenticator) tokenPrincipal(header string) *Principal {
	scheme, tok, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return nil
	}
	h := sha256.Sum256([]byte(strings.TrimSpace(tok)))
	// Hashing first makes the map lookup leak nothing useful about the token;
	// the constant-time compare guards the final match anyway.
	for known, name := range a.cfg.Tokens {
		if subtle.ConstantTimeCompare(known[:], h[:]) == 1 {
			return &Principal{Kind: "token", Name: name}
		}
	}
	return nil
}

// sameOrigin accepts requests whose Origin (or, failing that, Referer) matches
// the Host they were sent to, plus requests with neither header (non-browser
// clients; a browser always sends Origin on cross-site POST/PUT/PATCH/DELETE).
func sameOrigin(r *http.Request) bool {
	if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		return false
	}
	src := r.Header.Get("Origin")
	if src == "" {
		src = r.Header.Get("Referer")
	}
	if src == "" {
		return true
	}
	if src == "null" { // opaque origin (sandboxed frame, some redirects)
		return false
	}
	u, err := url.Parse(src)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}

func writeAuthError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// ---------------------------------------------------------------------------
// Signed cookies
// ---------------------------------------------------------------------------

type sessionData struct {
	Principal
	Exp int64 `json:"exp"`
}

type loginData struct {
	State    string `json:"state"`
	Nonce    string `json:"nonce"`
	Verifier string `json:"verifier"`
	Next     string `json:"next"`
	Exp      int64  `json:"exp"`
}

// sign returns base64(payload).base64(HMAC-SHA256(purpose|payload)). The
// purpose stops a login cookie being replayed as a session cookie.
func (a *Authenticator) sign(purpose string, v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(b)
	return payload + "." + a.mac(purpose, payload), nil
}

func (a *Authenticator) verify(purpose, value string, v any) bool {
	payload, sig, ok := strings.Cut(value, ".")
	if !ok || !hmac.Equal([]byte(sig), []byte(a.mac(purpose, payload))) {
		return false
	}
	b, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return false
	}
	return json.Unmarshal(b, v) == nil
}

func (a *Authenticator) mac(purpose, payload string) string {
	m := hmac.New(sha256.New, a.cfg.SessionKey)
	m.Write([]byte(purpose + "|" + payload))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (a *Authenticator) sessionPrincipal(value string) *Principal {
	if len(a.cfg.SessionKey) == 0 {
		return nil
	}
	var s sessionData
	if !a.verify("session", value, &s) || a.now().Unix() >= s.Exp {
		return nil
	}
	p := s.Principal
	p.Kind = "user"
	return &p
}

func (a *Authenticator) setCookie(w http.ResponseWriter, name, value, path string, ttl time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: path,
		MaxAge: int(ttl.Seconds()), HttpOnly: true, Secure: a.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (a *Authenticator) clearCookie(w http.ResponseWriter, name, path string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: path, MaxAge: -1,
		HttpOnly: true, Secure: a.cfg.CookieSecure, SameSite: http.SameSiteLaxMode})
}

func randomString() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// safeNext keeps post-login redirects on this site.
func safeNext(next string) string {
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.HasPrefix(next, "/\\") {
		return "/ui/"
	}
	return next
}

// ---------------------------------------------------------------------------
// /auth/* endpoints
// ---------------------------------------------------------------------------

// RegisterRoutes adds /auth/login, /auth/callback, /auth/logout and /auth/me.
func (a *Authenticator) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /auth/login", a.loginHandler)
	mux.HandleFunc("GET /auth/callback", a.callbackHandler)
	mux.HandleFunc("POST /auth/logout", a.logoutHandler)
	mux.HandleFunc("GET /auth/me", a.meHandler)
	mux.HandleFunc("GET /auth/signed-out", signedOutHandler)
}

func signedOutHandler(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(`<!doctype html><meta charset="utf-8"><title>Signed out</title>
<body style="font-family:system-ui;background:#0f1117;color:#e2e8f0;display:grid;place-items:center;height:100vh;margin:0">
<div style="text-align:center"><p>You are signed out of the Web Security Scanner.</p>
<p style="color:#94a3b8;font-size:13px">Your Authelia session is still active, so signing in again will not ask for credentials.</p>
<p><a href="/ui/" style="color:#60a5fa">Sign in again</a></p></div></body>`))
}

func (a *Authenticator) oauthConfig(ctx context.Context) (*oauth2.Config, *oidc.Provider, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.provider == nil {
		p, err := oidc.NewProvider(ctx, a.cfg.Issuer)
		if err != nil {
			return nil, nil, fmt.Errorf("OIDC discovery for %s: %w", a.cfg.Issuer, err)
		}
		a.provider = p
	}
	return &oauth2.Config{
		ClientID:     a.cfg.ClientID,
		ClientSecret: a.cfg.ClientSecret,
		RedirectURL:  a.cfg.RedirectURL,
		Endpoint:     a.provider.Endpoint(),
		Scopes:       []string{oidc.ScopeOpenID, "profile", "email", "groups"},
	}, a.provider, nil
}

func (a *Authenticator) loginHandler(w http.ResponseWriter, r *http.Request) {
	if a.cfg.Disabled {
		http.Redirect(w, r, safeNext(r.URL.Query().Get("next")), http.StatusFound)
		return
	}
	if !a.cfg.OIDCEnabled() {
		writeAuthError(w, http.StatusServiceUnavailable, "browser sign-in is not configured (OIDC_ISSUER unset); use an API token")
		return
	}
	oc, _, err := a.oauthConfig(r.Context())
	if err != nil {
		log.Printf("auth: %v", err)
		writeAuthError(w, http.StatusBadGateway, "identity provider unavailable")
		return
	}
	ld := loginData{
		State: randomString(), Nonce: randomString(), Verifier: oauth2.GenerateVerifier(),
		Next: safeNext(r.URL.Query().Get("next")), Exp: a.now().Add(loginTTL).Unix(),
	}
	v, err := a.sign("login", ld)
	if err != nil {
		writeAuthError(w, http.StatusInternalServerError, "could not start sign-in")
		return
	}
	a.setCookie(w, loginCookie, v, "/auth/", loginTTL)
	http.Redirect(w, r, oc.AuthCodeURL(ld.State, oidc.Nonce(ld.Nonce), oauth2.S256ChallengeOption(ld.Verifier)), http.StatusFound)
}

func (a *Authenticator) callbackHandler(w http.ResponseWriter, r *http.Request) {
	if !a.cfg.OIDCEnabled() {
		writeAuthError(w, http.StatusServiceUnavailable, "browser sign-in is not configured")
		return
	}
	fail := func(status int, msg string, err error) {
		if err != nil {
			log.Printf("auth: callback: %s: %v", msg, err)
		}
		a.clearCookie(w, loginCookie, "/auth/")
		writeAuthError(w, status, msg)
	}

	c, err := r.Cookie(loginCookie)
	var ld loginData
	if err != nil || !a.verify("login", c.Value, &ld) || a.now().Unix() >= ld.Exp {
		fail(http.StatusBadRequest, "sign-in expired or was started elsewhere; try again", nil)
		return
	}
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		fail(http.StatusForbidden, "identity provider refused sign-in: "+e, nil)
		return
	}
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(ld.State)) != 1 {
		fail(http.StatusBadRequest, "sign-in state mismatch", nil)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	oc, provider, err := a.oauthConfig(ctx)
	if err != nil {
		fail(http.StatusBadGateway, "identity provider unavailable", err)
		return
	}
	tok, err := oc.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(ld.Verifier))
	if err != nil {
		fail(http.StatusBadGateway, "code exchange failed", err)
		return
	}
	rawID, _ := tok.Extra("id_token").(string)
	if rawID == "" {
		fail(http.StatusBadGateway, "no id_token in token response", nil)
		return
	}
	idt, err := provider.Verifier(&oidc.Config{ClientID: a.cfg.ClientID}).Verify(ctx, rawID)
	if err != nil {
		fail(http.StatusUnauthorized, "id_token verification failed", err)
		return
	}
	if subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(ld.Nonce)) != 1 {
		fail(http.StatusUnauthorized, "id_token nonce mismatch", nil)
		return
	}

	// Authelia keeps the ID token minimal by default; profile and groups come
	// from userinfo.
	var claims struct {
		PreferredUsername string   `json:"preferred_username"`
		Name              string   `json:"name"`
		Email             string   `json:"email"`
		Groups            []string `json:"groups"`
	}
	_ = idt.Claims(&claims)
	if ui, err := provider.UserInfo(ctx, oauth2.StaticTokenSource(tok)); err == nil {
		_ = ui.Claims(&claims)
	} else {
		log.Printf("auth: userinfo failed (using id_token claims): %v", err)
	}

	if len(a.cfg.AllowedGroups) > 0 && !slices.ContainsFunc(claims.Groups, func(g string) bool {
		return slices.Contains(a.cfg.AllowedGroups, g)
	}) {
		log.Printf("auth: denied %q (sub=%s): not in %v", claims.PreferredUsername, idt.Subject, a.cfg.AllowedGroups)
		fail(http.StatusForbidden, "your account is not in a group allowed to use this service", nil)
		return
	}

	name := claims.PreferredUsername
	if name == "" {
		name = idt.Subject
	}
	sv, err := a.sign("session", sessionData{
		Principal: Principal{Kind: "user", Name: name, Email: claims.Email, Groups: claims.Groups},
		Exp:       a.now().Add(sessionTTL).Unix(),
	})
	if err != nil {
		fail(http.StatusInternalServerError, "could not create session", err)
		return
	}
	a.clearCookie(w, loginCookie, "/auth/")
	a.setCookie(w, sessionCookie, sv, "/", sessionTTL)
	log.Printf("audit: user:%s signed in", name)
	http.Redirect(w, r, ld.Next, http.StatusFound)
}

func (a *Authenticator) logoutHandler(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		writeAuthError(w, http.StatusForbidden, "cross-origin request refused")
		return
	}
	a.clearCookie(w, sessionCookie, "/")
	// The Authelia session survives this, so the next visit signs straight back
	// in; this only ends the coordinator's session.
	http.Redirect(w, r, "/auth/signed-out", http.StatusSeeOther)
}

func (a *Authenticator) meHandler(w http.ResponseWriter, r *http.Request) {
	var p *Principal
	if a.cfg.Disabled {
		p = &Principal{Kind: "disabled", Name: "anonymous"}
	} else if h := r.Header.Get("Authorization"); h != "" {
		p = a.tokenPrincipal(h)
	} else if c, err := r.Cookie(sessionCookie); err == nil {
		p = a.sessionPrincipal(c.Value)
	}
	if p == nil {
		writeAuthError(w, http.StatusUnauthorized, "not signed in")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(p)
}
