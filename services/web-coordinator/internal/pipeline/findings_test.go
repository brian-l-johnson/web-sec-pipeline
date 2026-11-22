package pipeline

import (
	"strings"
	"testing"
)

const nucleiA = `{"template-id":"git-config-exposure","info":{"name":"Git","severity":"medium","classification":{"cwe-id":["cwe-538"]}},"matched-at":"https://a.example/.git/config"}`
const nucleiB = `{"template-id":"sqli-error-based","info":{"name":"SQLi","severity":"critical"},"matched-at":"https://a.example/search?q=1'"}`

func TestDecodeNucleiResults(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		wantIDs []string
		wantErr bool
	}{
		{"empty file", "", nil, false},
		{"whitespace only", "\n  \n", nil, false},
		{"json array (-json-export)", "[" + nucleiA + "," + nucleiB + "]", []string{"git-config-exposure", "sqli-error-based"}, false},
		{"empty json array", "[]", nil, false},
		{"jsonl (-jsonl -o)", nucleiA + "\n" + nucleiB + "\n", []string{"git-config-exposure", "sqli-error-based"}, false},
		{"jsonl concatenated without trailing newline", nucleiA + "\n" + nucleiB, []string{"git-config-exposure", "sqli-error-based"}, false},
		{"jsonl with blank lines between parts", nucleiA + "\n\n" + nucleiB + "\n", []string{"git-config-exposure", "sqli-error-based"}, false},
		{"truncated jsonl keeps earlier results", nucleiA + "\n{\"template-id\":", []string{"git-config-exposure"}, true},
		{"broken array", "[" + nucleiA, nil, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := decodeNucleiResults([]byte(tc.in))
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			var ids []string
			for _, r := range got {
				ids = append(ids, r.TemplateID)
			}
			if strings.Join(ids, ",") != strings.Join(tc.wantIDs, ",") {
				t.Fatalf("ids = %v, want %v", ids, tc.wantIDs)
			}
		})
	}
}

func TestDecodeNucleiResults_Fields(t *testing.T) {
	got, err := decodeNucleiResults([]byte(nucleiA + "\n"))
	if err != nil || len(got) != 1 {
		t.Fatalf("got %v, %v", got, err)
	}
	r := got[0]
	if r.MatchedAt != "https://a.example/.git/config" || r.Info.Severity != "medium" ||
		len(r.Info.Classification.CWEID) != 1 || r.Info.Classification.CWEID[0] != "cwe-538" {
		t.Fatalf("unexpected decode: %+v", r)
	}
}
