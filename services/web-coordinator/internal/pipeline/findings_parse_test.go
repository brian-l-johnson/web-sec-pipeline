package pipeline

// Parser tests against real scanner output. testdata/ holds reports produced
// by the runner images against a throwaway local app (host testapp:8000,
// session cookies already redacted to "***"):
//
//	zap-2.17-active.json   ZAP 2.17 traditional-json, active scan
//	zap-2.17-rescan.json   ZAP 2.17, a later passive scan of the same app
//	nuclei-3.11.jsonl      nuclei v3.11 -jsonl, two runner parts concatenated
//	nuclei-array.json      the same results as a JSON array (-json-export)
//
// When a scanner upgrade changes its output, add the new report here rather
// than editing these.

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/brian-l-johnson/web-sec-pipeline/services/web-coordinator/internal/findingid"
	"github.com/brian-l-johnson/web-sec-pipeline/services/web-coordinator/internal/store"
)

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func details(t *testing.T, f store.WebFinding) map[string]any {
	t.Helper()
	d := map[string]any{}
	if len(f.Details) > 0 {
		if err := json.Unmarshal(f.Details, &d); err != nil {
			t.Fatalf("details not JSON: %v", err)
		}
	}
	return d
}

func fingerprint(f store.WebFinding) string {
	in := findingid.Input{Tool: f.Tool, Title: f.Title, URL: f.URL, Details: f.Details}
	if f.TemplateID != nil {
		in.TemplateID = *f.TemplateID
	}
	return findingid.Compute(in)
}

func TestZAPFindings_RealReport(t *testing.T) {
	jobID := uuid.New()
	got, err := zapFindings(jobID, readFixture(t, "zap-2.17-active.json"))
	if err != nil {
		t.Fatal(err)
	}

	// One finding per alert instance: 1+1+1+4+4+5+4.
	if len(got) != 20 {
		t.Fatalf("got %d findings, want 20", len(got))
	}
	sev := map[string]int{}
	for _, f := range got {
		sev[f.Severity]++
		if f.JobID != jobID || f.Tool != "zap" || f.ID == uuid.Nil || f.URL == "" || f.Title == "" {
			t.Fatalf("incomplete finding: %+v", f)
		}
		if f.Description != nil && strings.ContainsAny(*f.Description, "<>") {
			t.Errorf("%s: description still has HTML: %q", f.Title, *f.Description)
		}
		if d := details(t, f); d["plugin_id"] == nil || d["method"] == nil {
			t.Errorf("%s: details missing plugin_id/method: %v", f.Title, d)
		}
	}
	if sev["high"] != 3 || sev["medium"] != 8 || sev["low"] != 9 {
		t.Errorf("severity counts %v, want high=3 medium=8 low=9", sev)
	}

	byTitle := map[string]store.WebFinding{}
	for _, f := range got {
		byTitle[f.Title] = f
	}
	sqli, ok := byTitle["SQL Injection"]
	if !ok {
		t.Fatal("SQL Injection missing")
	}
	if sqli.CWE == nil || *sqli.CWE != 89 || sqli.Evidence == nil || *sqli.Evidence != "HTTP/1.0 500 Internal Server Error" {
		t.Errorf("sqli cwe/evidence: %+v", sqli)
	}
	d := details(t, sqli)
	if d["plugin_id"] != "40018" || d["param"] != "id" || d["attack"] != "'" || d["confidence"] != "Low" || d["wasc_id"] != "19" {
		t.Errorf("sqli details: %v", d)
	}
	if s, _ := d["solution"].(string); s == "" || strings.Contains(s, "<p>") || !strings.Contains(s, "in place.\nIn general") {
		t.Errorf("solution not cleaned into lines: %q", s)
	}
}

// The fingerprint must ignore attack payloads in the URL, and must match the
// same issue in a later scan; that is what new/resolved tracking relies on.
func TestZAPFindings_FingerprintsAcrossScans(t *testing.T) {
	first, err := zapFindings(uuid.New(), readFixture(t, "zap-2.17-active.json"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := zapFindings(uuid.New(), readFixture(t, "zap-2.17-rescan.json"))
	if err != nil {
		t.Fatal(err)
	}

	for _, f := range first {
		if f.Title == "Cross Site Scripting (Reflected)" {
			if !strings.Contains(f.URL, "%3CscrIpt%3E") {
				t.Fatalf("fixture changed: %s", f.URL)
			}
			want := findingid.Compute(findingid.Input{Tool: "zap", URL: "http://testapp:8000/account?id=1",
				Details: json.RawMessage(`{"plugin_id":"40012","method":"GET","param":"id"}`)})
			if fingerprint(f) != want {
				t.Errorf("payload in URL changed the fingerprint")
			}
		}
	}

	seen := map[string]string{}
	for _, f := range first {
		seen[fingerprint(f)] = f.Title
	}
	shared, onlySecond := 0, 0
	for _, f := range second {
		if _, ok := seen[fingerprint(f)]; ok {
			shared++
		} else {
			onlySecond++
		}
	}
	// The rescan repeats the header findings on mostly the same URLs. If the
	// recipe or the parser drops something it relies on, shared collapses.
	if shared < 10 {
		t.Errorf("only %d of %d rescan findings matched the first scan", shared, len(second))
	}
	if onlySecond == 0 {
		t.Errorf("every rescan finding matched; the fixture has URLs only the rescan saw")
	}
}

func TestZAPFindings_FieldTypes(t *testing.T) {
	// ZAP has emitted ids as strings; a number must not sink the whole report.
	report := `{"site":[{"alerts":[
		{"alert":"A","riskdesc":"Medium (High)","cweid":693,"pluginid":10038,"wascid":"15","instances":[{"uri":"https://x.example/a","method":"GET"}]},
		{"alert":"B","riskdesc":"Informational (Low)","cweid":"-1","pluginid":"10027","wascid":null,"instances":[{"uri":"https://x.example/b"}]},
		{"alert":"C","riskdesc":"Low (Medium)","cweid":"0","pluginid":"0","instances":[]}
	]}]}`
	got, err := zapFindings(uuid.New(), []byte(report))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d findings, want 2 (alert C has no instances)", len(got))
	}
	a, b := got[0], got[1]
	if a.CWE == nil || *a.CWE != 693 || details(t, a)["plugin_id"] != "10038" || a.Severity != "medium" {
		t.Errorf("numeric ids: %+v %s", a, a.Details)
	}
	if b.CWE != nil || details(t, b)["wasc_id"] != nil || b.Severity != "info" {
		t.Errorf("absent ids: %+v %s", b, b.Details)
	}

	if _, err := zapFindings(uuid.New(), []byte(`{"site":[{"alerts":[{"cweid":{}}]}]}`)); err == nil {
		t.Error("object cweid should be an error")
	}
	if _, err := zapFindings(uuid.New(), []byte(`<html>`)); err == nil {
		t.Error("non-JSON should be an error")
	}
	if got, err := zapFindings(uuid.New(), []byte(`{"site":[]}`)); err != nil || len(got) != 0 {
		t.Errorf("empty report: %v %v", got, err)
	}
}

func TestNucleiFindings_RealReport(t *testing.T) {
	for _, name := range []string{"nuclei-3.11.jsonl", "nuclei-array.json"} {
		t.Run(name, func(t *testing.T) {
			got, err := nucleiFindings(uuid.New(), readFixture(t, name))
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 2 {
				t.Fatalf("got %d findings, want 2", len(got))
			}
			f := got[0]
			if f.Tool != "nuclei" || f.Severity != "critical" || f.TemplateID == nil || *f.TemplateID != "sqli-error-based" ||
				f.URL != "http://testapp:8000/account?id=1'" || f.Title == "" {
				t.Fatalf("finding: %+v", f)
			}
			if *got[0].TemplateID != *got[1].TemplateID || got[0].TemplateID == got[1].TemplateID {
				t.Error("template IDs should be equal values in separate allocations")
			}
			d := details(t, f)
			for _, k := range []string{"tags", "author", "type", "host", "request", "response", "curl_command"} {
				if d[k] == nil {
					t.Errorf("details missing %q", k)
				}
			}
			if req, _ := d["request"].(string); strings.Contains(req, "Cookie: ") && !strings.Contains(req, "Cookie: ***") {
				t.Error("fixture contains an unredacted cookie")
			}
			// Both runner parts found the same issue: one fingerprint.
			if fingerprint(got[0]) != fingerprint(got[1]) {
				t.Error("duplicate results should share a fingerprint")
			}
		})
	}
}

func TestNucleiFindings_PartialAndBroken(t *testing.T) {
	good := strings.SplitN(string(readFixture(t, "nuclei-3.11.jsonl")), "\n", 2)[0]
	got, err := nucleiFindings(uuid.New(), []byte(good+"\n{\"template-id\":\"cut-of"))
	if err == nil || len(got) != 1 {
		t.Fatalf("truncated: kept %d, err %v", len(got), err)
	}
	if got, err := nucleiFindings(uuid.New(), []byte("not json")); err == nil || len(got) != 0 {
		t.Fatalf("garbage: %v %v", got, err)
	}
	if got, err := nucleiFindings(uuid.New(), nil); err != nil || len(got) != 0 {
		t.Fatalf("empty: %v %v", got, err)
	}
}

func TestTruncateKeepsUTF8(t *testing.T) {
	s := strings.Repeat("a", maxDetailBytes-1) + "é" + "tail" // é straddles the limit
	out := truncate(s, maxDetailBytes)
	if !utf8.ValidString(out) || !strings.HasSuffix(out, "…") || len(out) > maxDetailBytes+len("…") {
		t.Fatalf("bad truncation: valid=%v len=%d", utf8.ValidString(out), len(out))
	}
	if truncate("short", 10) != "short" {
		t.Fatal("short strings are unchanged")
	}
}

func TestZAPConfidence(t *testing.T) {
	for _, c := range []struct{ code, riskdesc, want string }{
		{"1", "High (Low)", "Low"},
		{"3", "Medium (High)", "High"},
		{"4", "High (Confirmed)", "Confirmed"},
		{"0", "Low (False Positive)", "False Positive"},
		{"", "Medium (Medium)", "Medium"},
		{"", "Medium", ""},
		{"High", "", "High"},
	} {
		if got := zapConfidence(c.code, c.riskdesc); got != c.want {
			t.Errorf("zapConfidence(%q, %q) = %q, want %q", c.code, c.riskdesc, got, c.want)
		}
	}
}

func TestCleanZAPText(t *testing.T) {
	in := "<p>First &amp; one.</p><p>Second<br/>line.</p>\n\n\n<ul><li>a</li><li>b</li></ul>"
	if got, want := cleanZAPText(in), "First & one.\nSecond\nline.\n\na\nb"; got != want {
		t.Errorf("cleanZAPText = %q, want %q", got, want)
	}
}
