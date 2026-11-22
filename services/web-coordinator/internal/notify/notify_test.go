package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestConfigFromEnv(t *testing.T) {
	for _, k := range []string{"NOTIFY_NTFY_URL", "NOTIFY_NTFY_TOKEN", "NOTIFY_NTFY_TOKEN_FILE", "NOTIFY_WEBHOOK_URL",
		"NOTIFY_WEBHOOK_TOKEN", "NOTIFY_WEBHOOK_TOKEN_FILE", "NOTIFY_MIN_SEVERITY", "NOTIFY_ON_FAILURE", "PUBLIC_URL"} {
		t.Setenv(k, "")
	}
	c, err := ConfigFromEnv()
	if err != nil || c.Enabled() || c.MinSeverity != "high" || !c.OnFailure {
		t.Fatalf("defaults: %+v %v", c, err)
	}
	t.Setenv("NOTIFY_MIN_SEVERITY", "urgent")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("bad severity accepted")
	}
	t.Setenv("NOTIFY_MIN_SEVERITY", "Medium")
	t.Setenv("NOTIFY_NTFY_URL", "ftp://x")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("non-http URL accepted")
	}
	t.Setenv("NOTIFY_NTFY_URL", "http://ntfy/topic")
	t.Setenv("NOTIFY_ON_FAILURE", "FALSE")
	t.Setenv("PUBLIC_URL", "https://coord.example/")
	c, err = ConfigFromEnv()
	if err != nil || !c.Enabled() || c.MinSeverity != "medium" || c.OnFailure || c.PublicURL != "https://coord.example" {
		t.Fatalf("parsed: %+v %v", c, err)
	}
	if l := New(c).Link("abc"); l != "https://coord.example/ui/job.html?id=abc" {
		t.Fatalf("link %q", l)
	}
}

func TestFormatNtfy(t *testing.T) {
	ev := Event{
		Kind: "new_findings", TargetURL: "https://app.example.com/x",
		NewCounts: map[string]int{"critical": 1, "high": 2}, NewTotal: 5, Resolved: 2,
		Top: []Item{{Severity: "critical", Title: "SQL *Injection*", URL: "https://app.example.com/a?id=1", Tool: "zap"}},
	}
	title, body, prio, tags := FormatNtfy(ev)
	if title != "New findings on app.example.com: 1 critical, 2 high" || prio != "urgent" || tags != "rotating_light" {
		t.Fatalf("title=%q prio=%q tags=%q", title, prio, tags)
	}
	for _, want := range []string{`SQL \*Injection\*`, "…and 4 more", "2 finding(s) resolved"} {
		if !strings.Contains(body, want) {
			t.Errorf("body missing %q:\n%s", want, body)
		}
	}
	ev.NewCounts = map[string]int{"high": 1}
	if _, _, prio, _ := FormatNtfy(ev); prio != "high" {
		t.Errorf("high-only priority %q", prio)
	}
	title, body, prio, _ = FormatNtfy(Event{Kind: "scan_failed", TargetURL: "https://b.example/", Reason: "refused: not allowed"})
	if title != "Scan failed: b.example" || !strings.Contains(body, "refused") || prio != "default" {
		t.Fatalf("failed: %q %q %q", title, body, prio)
	}
}

type recorder struct {
	mu     sync.Mutex
	reqs   []*http.Request
	bodies []string
	status []int // per-call status; last one repeats
}

func (r *recorder) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		defer r.mu.Unlock()
		b, _ := io.ReadAll(req.Body)
		r.reqs = append(r.reqs, req)
		r.bodies = append(r.bodies, string(b))
		code := r.status[min(len(r.reqs)-1, len(r.status)-1)]
		w.WriteHeader(code)
	}
}

func fastNotifier(cfg Config) *Notifier {
	n := New(cfg)
	n.backoff = []time.Duration{0, time.Millisecond, time.Millisecond}
	return n
}

func TestSendNtfyAndWebhook(t *testing.T) {
	ntfy := &recorder{status: []int{200}}
	hook := &recorder{status: []int{204}}
	ns, hs := httptest.NewServer(ntfy.handler()), httptest.NewServer(hook.handler())
	defer ns.Close()
	defer hs.Close()

	n := fastNotifier(Config{NtfyURL: ns.URL + "/web-sec", NtfyToken: "tk_abc", WebhookURL: hs.URL, WebhookToken: "wh", MinSeverity: "high"})
	ev := Event{Kind: "new_findings", JobID: "j1", TargetURL: "https://a.example/", Link: "https://c/ui/job.html?id=j1",
		NewCounts: map[string]int{"high": 1}, NewTotal: 1}
	if err := n.Send(context.Background(), ev); err != nil {
		t.Fatal(err)
	}
	r := ntfy.reqs[0]
	if r.URL.Path != "/web-sec" || r.Header.Get("Authorization") != "Bearer tk_abc" || r.Header.Get("Click") != ev.Link ||
		r.Header.Get("Priority") != "high" || r.Header.Get("Markdown") != "yes" || !strings.HasPrefix(r.Header.Get("Title"), "New findings") {
		t.Fatalf("ntfy request headers: %v", r.Header)
	}
	var got Event
	if err := json.Unmarshal([]byte(hook.bodies[0]), &got); err != nil || got.JobID != "j1" || got.NewCounts["high"] != 1 {
		t.Fatalf("webhook body %q: %v", hook.bodies[0], err)
	}
	if hook.reqs[0].Header.Get("Authorization") != "Bearer wh" || hook.reqs[0].Header.Get("Content-Type") != "application/json" {
		t.Fatalf("webhook headers %v", hook.reqs[0].Header)
	}
}

func TestRetries(t *testing.T) {
	flaky := &recorder{status: []int{502, 503, 200}}
	s := httptest.NewServer(flaky.handler())
	defer s.Close()
	if err := fastNotifier(Config{NtfyURL: s.URL}).Send(context.Background(), Event{Kind: "scan_failed"}); err != nil {
		t.Fatalf("should succeed on 3rd try: %v", err)
	}
	if len(flaky.reqs) != 3 {
		t.Fatalf("%d attempts", len(flaky.reqs))
	}

	denied := &recorder{status: []int{403}}
	s2 := httptest.NewServer(denied.handler())
	defer s2.Close()
	err := fastNotifier(Config{NtfyURL: s2.URL}).Send(context.Background(), Event{Kind: "scan_failed"})
	if err == nil || !strings.Contains(err.Error(), "403") || len(denied.reqs) != 1 {
		t.Fatalf("4xx should fail without retry: err=%v attempts=%d", err, len(denied.reqs))
	}
}

func TestDisabledIsNoop(t *testing.T) {
	if err := New(Config{}).Send(context.Background(), Event{}); err != nil {
		t.Fatal(err)
	}
}
