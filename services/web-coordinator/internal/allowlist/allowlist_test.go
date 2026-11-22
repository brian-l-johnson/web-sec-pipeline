package allowlist

import (
	"errors"
	"testing"
)

func TestParseRejectsUnsafeOrMalformed(t *testing.T) {
	for _, spec := range []string{
		"*", "*.", "0.0.0.0/0", "::/0", "*.com*", "*.localhost-no-dot",
		"https://a.example.com", "a.example.com:8443", "10.0.0.0/33",
	} {
		if _, err := Parse(spec); err == nil {
			t.Errorf("Parse(%q) accepted", spec)
		}
	}
}

func TestEmptyAllowsNothing(t *testing.T) {
	for _, spec := range []string{"", " , "} {
		l, err := Parse(spec)
		if err != nil {
			t.Fatal(err)
		}
		if l.Configured() {
			t.Errorf("%q: Configured() = true", spec)
		}
		if err := l.CheckURL("https://a.example.com/"); !errors.Is(err, ErrNotConfigured) {
			t.Errorf("%q: CheckURL err = %v, want ErrNotConfigured", spec, err)
		}
	}
	var nilList *List
	if nilList.AllowsHost("a.example.com") {
		t.Error("nil list allowed a host")
	}
}

func TestMatching(t *testing.T) {
	l, err := Parse(" App.Example.com, *.apps.blj.wtf ,10.0.0.0/8, 192.168.1.10, ::1 ")
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]bool{
		"https://app.example.com/":          true,
		"https://APP.example.com:8443/x":    true,
		"https://app.example.com./":         true, // trailing-dot FQDN
		"https://other.example.com/":        false,
		"https://evilapp.example.com/":      false,
		"https://mealie.apps.blj.wtf/":      true,
		"https://a.b.apps.blj.wtf/":         true,
		"https://apps.blj.wtf/":             false, // wildcard excludes apex
		"https://apps.blj.wtf.evil.com/":    false,
		"https://xapps.blj.wtf/":            false,
		"http://10.1.2.3:8000/":             true,
		"http://11.1.2.3/":                  false,
		"http://192.168.1.10/":              true,
		"http://192.168.1.11/":              false,
		"http://[::1]:8080/":                true,
		"http://10.1.2.3.apps.blj.wtf/":     true, // a name, matched by suffix
		"https://app.example.com@evil.com/": false,
		"not a url":                         false,
		"https:///nohost":                   false,
	}
	for u, want := range cases {
		if got := l.CheckURL(u) == nil; got != want {
			t.Errorf("CheckURL(%q) allowed=%v, want %v", u, got, want)
		}
	}
}

func TestWildcardDoesNotMatchIPLiterals(t *testing.T) {
	l, _ := Parse("*.0.0.10")
	if l.CheckURL("http://10.0.0.10/") == nil {
		t.Error("name wildcard matched an IP literal")
	}
}

func TestCheckScanCoversScope(t *testing.T) {
	l, _ := Parse("app.example.com,api.example.com")
	if err := l.CheckScan("https://app.example.com/", []string{"https://api.example.com/*", " "}); err != nil {
		t.Errorf("allowed scan rejected: %v", err)
	}
	if err := l.CheckScan("https://app.example.com/", []string{"https://evil.com/*"}); err == nil {
		t.Error("scope entry outside allowlist accepted")
	}
	if err := l.CheckScan("https://evil.com/", nil); err == nil {
		t.Error("target outside allowlist accepted")
	}
}
