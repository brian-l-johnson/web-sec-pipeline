package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

const testToken = "tok_0123456789abcdef0123456789abcdef"

// ---------------------------------------------------------------------------
// Fake OIDC provider
// ---------------------------------------------------------------------------

type fakeIdP struct {
	srv       *httptest.Server
	key       *rsa.PrivateKey
	challenge string // code_challenge from the last authorize request
	nonce     string
	badNonce  bool
	groups    []string
	clientID  string
	secret    string
}

func newFakeIdP(t *testing.T) *fakeIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIdP{key: key, groups: []string{"admins"}, clientID: "web-coordinator", secret: "s3cret"}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                f.srv.URL,
			"authorization_endpoint":                f.srv.URL + "/authorize",
			"token_endpoint":                        f.srv.URL + "/token",
			"userinfo_endpoint":                     f.srv.URL + "/userinfo",
			"jwks_uri":                              f.srv.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &f.key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"},
		}})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		id, sec, _ := r.BasicAuth()
		if r.PostFormValue("client_id") != "" { // client_secret_post
			id, sec = r.PostFormValue("client_id"), r.PostFormValue("client_secret")
		}
		if id != f.clientID || sec != f.secret || r.PostFormValue("code") != "good-code" {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		sum := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != f.challenge {
			http.Error(w, `{"error":"invalid_grant","error_description":"pkce"}`, http.StatusBadRequest)
			return
		}
		nonce := f.nonce
		if f.badNonce {
			nonce = "something-else"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "at-1", "token_type": "Bearer", "expires_in": 300,
			"id_token": f.idToken(t, nonce),
		})
	})
	mux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer at-1" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"sub": "u-123", "preferred_username": "brian", "email": "b@example.com", "groups": f.groups,
		})
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeIdP) idToken(t *testing.T, nonce string) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: f.key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	claims, _ := json.Marshal(map[string]any{
		"iss": f.srv.URL, "sub": "u-123", "aud": f.clientID, "nonce": nonce,
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
	})
	obj, err := signer.Sign(claims)
	if err != nil {
		t.Fatal(err)
	}
	s, err := obj.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func testConfig(issuer string) Config {
	tokens, _ := parseTokens("ci:" + testToken)
	return Config{
		Issuer: issuer, ClientID: "web-coordinator", ClientSecret: "s3cret",
		RedirectURL: "https://coord.example/auth/callback",
		SessionKey:  []byte("0123456789abcdef0123456789abcdef"),
		Tokens:      tokens, CookieSecure: true,
	}
}

// app is the protected app: echoes the principal so tests can assert on it.
func app(a *Authenticator) http.Handler {
	mux := http.NewServeMux()
	a.RegisterRoutes(mux)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok " + PrincipalFrom(r.Context()).String()))
	})
	return a.Middleware(mux)
}

func do(h http.Handler, method, target string, mod func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, nil)
	r.Host = "coord.example"
	if mod != nil {
		mod(r)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func cookieFrom(w *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == name && c.MaxAge >= 0 {
			return c
		}
	}
	return nil
}

func (a *Authenticator) mustSession(t *testing.T, p Principal, exp time.Time) string {
	t.Helper()
	v, err := a.sign("session", sessionData{Principal: p, Exp: exp.Unix()})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

func TestConfigFromEnv(t *testing.T) {
	clear := func() {
		for _, k := range []string{"AUTH_MODE", "OIDC_ISSUER", "OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET",
			"OIDC_CLIENT_SECRET_FILE", "OIDC_REDIRECT_URL", "OIDC_ALLOWED_GROUPS", "SESSION_KEY",
			"SESSION_KEY_FILE", "API_TOKENS", "API_TOKENS_FILE", "COOKIE_INSECURE"} {
			t.Setenv(k, "")
		}
	}
	t.Run("nothing configured is an error", func(t *testing.T) {
		clear()
		if _, err := ConfigFromEnv(); err == nil {
			t.Fatal("expected error")
		}
	})
	t.Run("disabled", func(t *testing.T) {
		clear()
		t.Setenv("AUTH_MODE", "disabled")
		c, err := ConfigFromEnv()
		if err != nil || !c.Disabled {
			t.Fatalf("c=%+v err=%v", c, err)
		}
	})
	t.Run("bad mode", func(t *testing.T) {
		clear()
		t.Setenv("AUTH_MODE", "off")
		if _, err := ConfigFromEnv(); err == nil {
			t.Fatal("expected error")
		}
	})
	t.Run("tokens only", func(t *testing.T) {
		clear()
		t.Setenv("API_TOKENS", "ci:"+testToken+"\n# comment\n, skill:"+strings.Repeat("x", 40))
		c, err := ConfigFromEnv()
		if err != nil || len(c.Tokens) != 2 || c.OIDCEnabled() {
			t.Fatalf("c=%+v err=%v", c, err)
		}
	})
	t.Run("token problems", func(t *testing.T) {
		for _, spec := range []string{"ci:short", "notoken", ":" + testToken, "a:" + testToken + ",b:" + testToken} {
			clear()
			t.Setenv("API_TOKENS", spec)
			if _, err := ConfigFromEnv(); err == nil {
				t.Errorf("%q accepted", spec)
			}
		}
	})
	t.Run("oidc needs client, redirect and session key", func(t *testing.T) {
		clear()
		t.Setenv("OIDC_ISSUER", "https://auth.example")
		if _, err := ConfigFromEnv(); err == nil {
			t.Fatal("missing client accepted")
		}
		t.Setenv("OIDC_CLIENT_ID", "id")
		t.Setenv("OIDC_CLIENT_SECRET", "sec")
		t.Setenv("OIDC_REDIRECT_URL", "https://c/auth/callback")
		t.Setenv("SESSION_KEY", "short")
		if _, err := ConfigFromEnv(); err == nil {
			t.Fatal("short session key accepted")
		}
		t.Setenv("SESSION_KEY", strings.Repeat("k", 32))
		t.Setenv("OIDC_ALLOWED_GROUPS", "admins, sec ")
		c, err := ConfigFromEnv()
		if err != nil || !c.OIDCEnabled() || len(c.AllowedGroups) != 2 || !c.CookieSecure {
			t.Fatalf("c=%+v err=%v", c, err)
		}
	})
}

// ---------------------------------------------------------------------------
// Middleware
// ---------------------------------------------------------------------------

func TestMiddleware(t *testing.T) {
	a := New(testConfig("https://idp.invalid"))
	h := app(a)
	session := a.mustSession(t, Principal{Name: "brian"}, time.Now().Add(time.Hour))
	withCookie := func(v string) func(*http.Request) {
		return func(r *http.Request) { r.AddCookie(&http.Cookie{Name: sessionCookie, Value: v}) }
	}

	cases := []struct {
		name     string
		method   string
		path     string
		mod      func(*http.Request)
		status   int
		bodyHas  string
		location string
	}{
		{"health is public", "GET", "/health", nil, 200, "ok anonymous", ""},
		{"POST /health is not public", "POST", "/health", nil, 401, "authentication required", ""},
		{"api without credentials", "GET", "/jobs", nil, 401, "authentication required", ""},
		{"ui redirects to sign-in", "GET", "/ui/job.html?id=1", nil, 302, "", "/auth/login?next=%2Fui%2Fjob.html%3Fid%3D1"},
		{"root redirects to sign-in", "GET", "/", nil, 302, "", "/auth/login?next=%2F"},
		{"valid token", "GET", "/jobs", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+testToken) }, 200, "ok token:ci", ""},
		{"token scheme case-insensitive", "POST", "/jobs", func(r *http.Request) { r.Header.Set("Authorization", "bearer "+testToken) }, 200, "ok token:ci", ""},
		{"wrong token", "GET", "/jobs", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+testToken+"x") }, 401, "invalid API token", ""},
		{"basic auth is not a token", "GET", "/jobs", func(r *http.Request) { r.SetBasicAuth("ci", testToken) }, 401, "invalid API token", ""},
		{"bad token does not fall back to cookie", "GET", "/jobs", func(r *http.Request) {
			withCookie(session)(r)
			r.Header.Set("Authorization", "Bearer nope")
		}, 401, "invalid API token", ""},
		{"valid session", "GET", "/jobs", withCookie(session), 200, "ok user:brian", ""},
		{"tampered session", "GET", "/jobs", withCookie(session[:len(session)-2] + "xx"), 401, "", ""},
		{"expired session", "GET", "/jobs", withCookie(a.mustSession(t, Principal{Name: "b"}, time.Now().Add(-time.Second))), 401, "", ""},
		{"session POST same origin", "POST", "/jobs", func(r *http.Request) {
			withCookie(session)(r)
			r.Header.Set("Origin", "https://coord.example")
		}, 200, "ok user:brian", ""},
		{"session POST cross origin", "POST", "/jobs", func(r *http.Request) {
			withCookie(session)(r)
			r.Header.Set("Origin", "https://evil.example")
		}, 403, "cross-origin", ""},
		{"session DELETE cross-site fetch metadata", "DELETE", "/targets/1", func(r *http.Request) {
			withCookie(session)(r)
			r.Header.Set("Sec-Fetch-Site", "cross-site")
		}, 403, "cross-origin", ""},
		{"session POST opaque origin", "POST", "/jobs", func(r *http.Request) {
			withCookie(session)(r)
			r.Header.Set("Origin", "null")
		}, 403, "cross-origin", ""},
		{"session POST referer fallback", "POST", "/jobs", func(r *http.Request) {
			withCookie(session)(r)
			r.Header.Set("Referer", "https://evil.example/x")
		}, 403, "cross-origin", ""},
		{"token POST cross origin is fine", "POST", "/jobs", func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer "+testToken)
			r.Header.Set("Origin", "https://evil.example")
		}, 200, "ok token:ci", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := do(h, tc.method, tc.path, tc.mod)
			if w.Code != tc.status {
				t.Fatalf("status %d, want %d (body %q)", w.Code, tc.status, w.Body.String())
			}
			if tc.bodyHas != "" && !strings.Contains(w.Body.String(), tc.bodyHas) {
				t.Errorf("body %q missing %q", w.Body.String(), tc.bodyHas)
			}
			if tc.location != "" && w.Header().Get("Location") != tc.location {
				t.Errorf("Location %q, want %q", w.Header().Get("Location"), tc.location)
			}
		})
	}
}

func TestLoginCookieCannotBeUsedAsSession(t *testing.T) {
	a := New(testConfig("https://idp.invalid"))
	v, _ := a.sign("login", sessionData{Principal: Principal{Name: "x"}, Exp: time.Now().Add(time.Hour).Unix()})
	if a.sessionPrincipal(v) != nil {
		t.Fatal("login-purpose value accepted as session")
	}
}

func TestSessionFromOtherKeyRejected(t *testing.T) {
	a := New(testConfig("https://idp.invalid"))
	other := testConfig("https://idp.invalid")
	other.SessionKey = []byte("ffffffffffffffffffffffffffffffff")
	v := New(other).mustSession(t, Principal{Name: "x"}, time.Now().Add(time.Hour))
	if a.sessionPrincipal(v) != nil {
		t.Fatal("session signed with another key accepted")
	}
}

func TestDisabledMode(t *testing.T) {
	h := app(New(Config{Disabled: true}))
	if w := do(h, "DELETE", "/targets/1", nil); w.Code != 200 || w.Body.String() != "ok disabled:anonymous" {
		t.Fatalf("got %d %q", w.Code, w.Body.String())
	}
}

func TestTokensOnlyHasNoBrowserSignIn(t *testing.T) {
	cfg := testConfig("")
	cfg.SessionKey = nil
	h := app(New(cfg))
	if w := do(h, "GET", "/ui/", nil); w.Code != 401 {
		t.Fatalf("ui without OIDC: %d, want 401", w.Code)
	}
	if w := do(h, "GET", "/auth/login", nil); w.Code != 503 {
		t.Fatalf("/auth/login without OIDC: %d, want 503", w.Code)
	}
}

func TestSafeNext(t *testing.T) {
	for in, want := range map[string]string{
		"/ui/job.html?id=1": "/ui/job.html?id=1",
		"":                  "/ui/",
		"//evil.com/x":      "/ui/",
		"/\\evil.com":       "/ui/",
		"https://evil.com":  "/ui/",
		"ui/":               "/ui/",
	} {
		if got := safeNext(in); got != want {
			t.Errorf("safeNext(%q) = %q, want %q", in, got, want)
		}
	}
}

// ---------------------------------------------------------------------------
// Full OIDC flow
// ---------------------------------------------------------------------------

// signIn runs /auth/login → (fake IdP authorize) → /auth/callback and returns
// the callback response.
func signIn(t *testing.T, f *fakeIdP, h http.Handler, next string, tamper func(q url.Values)) *httptest.ResponseRecorder {
	t.Helper()
	w := do(h, "GET", "/auth/login?next="+url.QueryEscape(next), nil)
	if w.Code != 302 {
		t.Fatalf("login: %d %s", w.Code, w.Body.String())
	}
	authz, err := url.Parse(w.Header().Get("Location"))
	if err != nil || !strings.HasPrefix(authz.String(), f.srv.URL+"/authorize") {
		t.Fatalf("login redirect %q", w.Header().Get("Location"))
	}
	q := authz.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("nonce") == "" ||
		!strings.Contains(q.Get("scope"), "groups") || q.Get("client_id") != f.clientID {
		t.Fatalf("authorize params %v", q)
	}
	f.challenge, f.nonce = q.Get("code_challenge"), q.Get("nonce")
	lc := cookieFrom(w, loginCookie)
	if lc == nil || !lc.HttpOnly || !lc.Secure || lc.Path != "/auth/" {
		t.Fatalf("login cookie %+v", lc)
	}

	cb := url.Values{"code": {"good-code"}, "state": {q.Get("state")}}
	if tamper != nil {
		tamper(cb)
	}
	return do(h, "GET", "/auth/callback?"+cb.Encode(), func(r *http.Request) { r.AddCookie(lc) })
}

func TestOIDCSignInFlow(t *testing.T) {
	f := newFakeIdP(t)
	cfg := testConfig(f.srv.URL)
	cfg.AllowedGroups = []string{"admins"}
	h := app(New(cfg))

	w := signIn(t, f, h, "/ui/targets.html", nil)
	if w.Code != 302 || w.Header().Get("Location") != "/ui/targets.html" {
		t.Fatalf("callback: %d %q %s", w.Code, w.Header().Get("Location"), w.Body.String())
	}
	sc := cookieFrom(w, sessionCookie)
	if sc == nil || !sc.HttpOnly || !sc.Secure || sc.SameSite != http.SameSiteLaxMode || sc.Path != "/" {
		t.Fatalf("session cookie %+v", sc)
	}

	w = do(h, "GET", "/auth/me", func(r *http.Request) { r.AddCookie(sc) })
	var p Principal
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil || p.Name != "brian" || p.Kind != "user" ||
		p.Email != "b@example.com" || len(p.Groups) != 1 {
		t.Fatalf("/auth/me: %d %s", w.Code, w.Body.String())
	}
	if w := do(h, "GET", "/jobs", func(r *http.Request) { r.AddCookie(sc) }); w.Body.String() != "ok user:brian" {
		t.Fatalf("api with session: %d %q", w.Code, w.Body.String())
	}

	// Logout clears the cookie.
	w = do(h, "POST", "/auth/logout", func(r *http.Request) {
		r.AddCookie(sc)
		r.Header.Set("Origin", "https://coord.example")
	})
	cleared := false
	for _, c := range w.Result().Cookies() {
		cleared = cleared || (c.Name == sessionCookie && c.MaxAge < 0)
	}
	if w.Code != http.StatusSeeOther || !cleared {
		t.Fatalf("logout: %d cleared=%v", w.Code, cleared)
	}
}

func TestOIDCRejections(t *testing.T) {
	t.Run("user not in allowed group", func(t *testing.T) {
		f := newFakeIdP(t)
		f.groups = []string{"users"}
		cfg := testConfig(f.srv.URL)
		cfg.AllowedGroups = []string{"admins"}
		w := signIn(t, f, app(New(cfg)), "/ui/", nil)
		if w.Code != 403 || cookieFrom(w, sessionCookie) != nil {
			t.Fatalf("got %d, session=%v", w.Code, cookieFrom(w, sessionCookie))
		}
	})
	t.Run("state mismatch", func(t *testing.T) {
		f := newFakeIdP(t)
		w := signIn(t, f, app(New(testConfig(f.srv.URL))), "/ui/", func(q url.Values) { q.Set("state", "forged") })
		if w.Code != 400 || cookieFrom(w, sessionCookie) != nil {
			t.Fatalf("got %d", w.Code)
		}
	})
	t.Run("nonce mismatch", func(t *testing.T) {
		f := newFakeIdP(t)
		f.badNonce = true
		w := signIn(t, f, app(New(testConfig(f.srv.URL))), "/ui/", nil)
		if w.Code != 401 || cookieFrom(w, sessionCookie) != nil {
			t.Fatalf("got %d", w.Code)
		}
	})
	t.Run("bad code", func(t *testing.T) {
		f := newFakeIdP(t)
		w := signIn(t, f, app(New(testConfig(f.srv.URL))), "/ui/", func(q url.Values) { q.Set("code", "stolen") })
		if w.Code != 502 || cookieFrom(w, sessionCookie) != nil {
			t.Fatalf("got %d", w.Code)
		}
	})
	t.Run("provider error", func(t *testing.T) {
		f := newFakeIdP(t)
		w := signIn(t, f, app(New(testConfig(f.srv.URL))), "/ui/", func(q url.Values) { q.Set("error", "access_denied") })
		if w.Code != 403 {
			t.Fatalf("got %d", w.Code)
		}
	})
	t.Run("callback without login cookie", func(t *testing.T) {
		f := newFakeIdP(t)
		w := do(app(New(testConfig(f.srv.URL))), "GET", "/auth/callback?code=good-code&state=x", nil)
		if w.Code != 400 {
			t.Fatalf("got %d", w.Code)
		}
	})
	t.Run("open redirect in next is neutralized", func(t *testing.T) {
		f := newFakeIdP(t)
		w := signIn(t, f, app(New(testConfig(f.srv.URL))), "//evil.com/", nil)
		if w.Code != 302 || w.Header().Get("Location") != "/ui/" {
			t.Fatalf("got %d %q", w.Code, w.Header().Get("Location"))
		}
	})
	t.Run("identity provider down at login", func(t *testing.T) {
		w := do(app(New(testConfig("http://127.0.0.1:1"))), "GET", "/auth/login", nil)
		if w.Code != 502 {
			t.Fatalf("got %d", w.Code)
		}
	})
}
