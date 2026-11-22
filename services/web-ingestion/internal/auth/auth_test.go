package auth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const tok = "tok_0123456789abcdef0123456789abcdef"

func TestFromEnv(t *testing.T) {
	t.Setenv("API_TOKENS_FILE", "")
	t.Setenv("AUTH_MODE", "")
	t.Setenv("API_TOKENS", "")
	if _, err := FromEnv(); err == nil {
		t.Fatal("no tokens accepted")
	}
	t.Setenv("AUTH_MODE", "nope")
	if _, err := FromEnv(); err == nil {
		t.Fatal("bad AUTH_MODE accepted")
	}
	t.Setenv("AUTH_MODE", "disabled")
	if tk, err := FromEnv(); err != nil || !tk.Disabled() {
		t.Fatalf("disabled: %v %v", tk, err)
	}
	t.Setenv("AUTH_MODE", "")
	t.Setenv("API_TOKENS", "ci:"+tok+"\n# c\nother:"+strings.Repeat("y", 32))
	if tk, err := FromEnv(); err != nil || tk.Count() != 2 {
		t.Fatalf("tokens: %v %v", tk, err)
	}
	for _, bad := range []string{"ci:short", "notoken", "a:" + tok + ",b:" + tok} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q) accepted", bad)
		}
	}
}

func TestRequire(t *testing.T) {
	tk, _ := Parse("ci:" + tok)
	h := tk.Require(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusAccepted) })
	for hdr, want := range map[string]int{
		"":                    401,
		"Bearer " + tok:       202,
		"bearer " + tok:       202,
		"Bearer " + tok + "x": 401,
		"Basic " + tok:        401,
		tok:                   401,
	} {
		r := httptest.NewRequest("POST", "/scan", nil)
		if hdr != "" {
			r.Header.Set("Authorization", hdr)
		}
		w := httptest.NewRecorder()
		h(w, r)
		if w.Code != want {
			t.Errorf("Authorization %q: %d, want %d", hdr, w.Code, want)
		}
	}
	disabled := &Tokens{disabled: true}
	w := httptest.NewRecorder()
	disabled.Require(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(202) })(w, httptest.NewRequest("POST", "/scan", nil))
	if w.Code != 202 {
		t.Fatalf("disabled mode blocked request: %d", w.Code)
	}
}
