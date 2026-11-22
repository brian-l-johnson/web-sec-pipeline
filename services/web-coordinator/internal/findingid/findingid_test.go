package findingid

import (
	"encoding/json"
	"testing"
)

func TestNormalizeURL(t *testing.T) {
	cases := map[string]string{
		"https://App.Example.com/a/b?x=1&y=2#frag":  "https://app.example.com/a/b?x&y",
		"https://app.example.com:443/a?y=2&x=1&x=3": "https://app.example.com/a?x&y",
		"http://app.example.com:80":                 "http://app.example.com/",
		"http://app.example.com:8080/a":             "http://app.example.com:8080/a",
		"https://app.example.com/search?q=1'":       "https://app.example.com/search?q",
		"https://app.example.com/a%2Fb":             "https://app.example.com/a%2Fb",
		"https://app.example.com/?a%5B%5D=1":        "https://app.example.com/?a[]",
		"  Not A URL ":                              "not a url",
	}
	for in, want := range cases {
		if got := NormalizeURL(in); got != want {
			t.Errorf("NormalizeURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func zap(plugin, method, param, url string) Input {
	d, _ := json.Marshal(map[string]string{"plugin_id": plugin, "method": method, "param": param, "attack": "' OR 1=1"})
	return Input{Tool: "zap", Title: "SQL Injection", URL: url, Details: d}
}

func TestStableAcrossRunNoise(t *testing.T) {
	a := zap("40018", "GET", "id", "https://app.example.com/account?id=1")
	b := zap("40018", "get", "id", "https://APP.example.com:443/account?id=%27#x")
	b.Details, _ = json.Marshal(map[string]string{"plugin_id": "40018", "method": "get", "param": "id", "attack": "different payload"})
	if Compute(a) != Compute(b) {
		t.Fatal("fingerprint changed with payload/case/port/fragment/value noise")
	}
	if fp := Compute(a); len(fp) != len(Version)+1+32 || fp[:len(Version)+1] != Version+":" {
		t.Fatalf("length %d", len(Compute(a)))
	}
}

func TestDistinguishesRealDifferences(t *testing.T) {
	base := zap("40018", "GET", "id", "https://app.example.com/account?id=1")
	others := []Input{
		zap("40012", "GET", "id", "https://app.example.com/account?id=1"),        // other rule
		zap("40018", "POST", "id", "https://app.example.com/account?id=1"),       // other method
		zap("40018", "GET", "name", "https://app.example.com/account?id=1"),      // other param
		zap("40018", "GET", "id", "https://app.example.com/profile?id=1"),        // other path
		zap("40018", "GET", "id", "https://other.example.com/account?id=1"),      // other host
		zap("40018", "GET", "id", "https://app.example.com/account?id=1&page=2"), // other param set
		{Tool: "nuclei", Title: "SQL Injection", URL: "https://app.example.com/account?id=1", TemplateID: "40018"},
	}
	seen := map[string]int{Compute(base): -1}
	for i, o := range others {
		fp := Compute(o)
		if j, dup := seen[fp]; dup {
			t.Errorf("case %d collides with case %d", i, j)
		}
		seen[fp] = i
	}
}

func TestNucleiAndFallbacks(t *testing.T) {
	m := func(name string) json.RawMessage {
		d, _ := json.Marshal(map[string]string{"matcher_name": name})
		return d
	}
	n1 := Input{Tool: "nuclei", Title: "Git config", URL: "https://a.example/.git/config", TemplateID: "git-config", Details: m("")}
	n2 := Input{Tool: "nuclei", Title: "Git config (renamed)", URL: "https://a.example/.git/config", TemplateID: "git-config"}
	if Compute(n1) != Compute(n2) {
		t.Error("nuclei fingerprint should key on template id, not title")
	}
	n3 := Input{Tool: "nuclei", URL: "https://a.example/", TemplateID: "tech-detect", Details: m("nginx")}
	n4 := Input{Tool: "nuclei", URL: "https://a.example/", TemplateID: "tech-detect", Details: m("php")}
	if Compute(n3) == Compute(n4) {
		t.Error("different matcher names should differ")
	}
	z1 := Input{Tool: "zap", Title: "Missing  Header", URL: "https://a.example/"}
	z2 := Input{Tool: "ZAP", Title: "missing header", URL: "https://a.example/"}
	if Compute(z1) != Compute(z2) {
		t.Error("zap without plugin id should fall back to normalized title")
	}
	if Compute(Input{Tool: "manual", Title: "IDOR on /orders", URL: "https://a.example/orders/1"}) ==
		Compute(Input{Tool: "manual", Title: "IDOR on /orders", URL: "https://a.example/orders/2"}) {
		t.Error("different paths should differ")
	}
	if Compute(Input{Tool: "zap", Title: "x", URL: "https://a/", Details: json.RawMessage("not json")}) == "" {
		t.Error("bad details should not break fingerprinting")
	}
}
