// Package findingid computes a stable fingerprint for a finding, so the same
// issue can be recognised across scans of the same target: carried-over
// triage, "new since last scan", and resolved-since-last-scan all key on it.
//
// The fingerprint covers what the issue is and where it is, and nothing that
// varies between otherwise identical runs:
//
//	tool | rule | method | location | parameter
//
//	rule      zap: plugin id (fallback: title); nuclei: template id + matcher
//	          name; anything else: lower-cased title
//	location  scheme://host[:non-default-port]/path?<sorted parameter NAMES>
//	          (values, fragments and default ports dropped, host lower-cased)
//	parameter zap's vulnerable parameter, when it reports one
//
// Changing the recipe re-keys every finding, so fingerprints carry a version
// prefix ("v1:<hex>"): bump Version and the startup backfill recomputes every
// row whose prefix differs.
package findingid

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"sort"
	"strings"
)

// Version is part of every fingerprint.
const Version = "v1"

// Input is the subset of a finding the fingerprint depends on.
type Input struct {
	Tool       string
	Title      string
	URL        string
	TemplateID string
	Details    json.RawMessage // zap: plugin_id, method, param; nuclei: matcher_name
}

// Compute returns "<Version>:<32 hex characters>".
func Compute(in Input) string {
	var d struct {
		PluginID    string `json:"plugin_id"`
		Method      string `json:"method"`
		Param       string `json:"param"`
		MatcherName string `json:"matcher_name"`
	}
	if len(in.Details) > 0 {
		_ = json.Unmarshal(in.Details, &d)
	}

	tool := strings.ToLower(strings.TrimSpace(in.Tool))
	var rule, method, param string
	switch tool {
	case "zap":
		rule = d.PluginID
		if rule == "" {
			rule = normTitle(in.Title)
		}
		method = strings.ToUpper(strings.TrimSpace(d.Method))
		param = strings.TrimSpace(d.Param)
	case "nuclei":
		rule = strings.TrimSpace(in.TemplateID)
		if rule == "" {
			rule = normTitle(in.Title)
		}
		if m := strings.TrimSpace(d.MatcherName); m != "" {
			rule += ":" + m
		}
	default:
		rule = normTitle(in.Title)
	}

	key := strings.Join([]string{Version, tool, rule, method, NormalizeURL(in.URL), param}, "|")
	sum := sha256.Sum256([]byte(key))
	return Version + ":" + hex.EncodeToString(sum[:16])
}

func normTitle(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(s)), " ")
}

// NormalizeURL reduces a URL to the parts that identify a location.
// Unparseable input is returned trimmed and lower-cased, so it still compares
// equal to itself across runs.
func NormalizeURL(raw string) string {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return strings.ToLower(raw)
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	if p := u.Port(); p != "" && !(scheme == "http" && p == "80") && !(scheme == "https" && p == "443") {
		host += ":" + p
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	out := scheme + "://" + host + path
	if names := paramNames(u.RawQuery); len(names) > 0 {
		out += "?" + strings.Join(names, "&")
	}
	return out
}

func paramNames(rawQuery string) []string {
	if rawQuery == "" {
		return nil
	}
	seen := map[string]bool{}
	for _, part := range strings.Split(rawQuery, "&") {
		name, _, _ := strings.Cut(part, "=")
		if n, err := url.QueryUnescape(name); err == nil {
			name = n
		}
		if name != "" {
			seen[name] = true
		}
	}
	names := make([]string, 0, len(seen))
	for n := range seen {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}
