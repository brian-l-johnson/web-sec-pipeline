// Package notify tells someone when a scan needs attention: new findings at
// or above a severity threshold, or a scan that failed or was refused.
//
// Configuration (environment); every sink is optional, none configured means
// notifications are off:
//
//	NOTIFY_NTFY_URL       ntfy topic URL, e.g. http://ntfy.ntfy.svc.cluster.local/web-sec
//	NOTIFY_NTFY_TOKEN     or NOTIFY_NTFY_TOKEN_FILE; ntfy access token (tk_...)
//	NOTIFY_WEBHOOK_URL    receives the Event as JSON (POST)
//	NOTIFY_WEBHOOK_TOKEN  or _FILE; sent as "Authorization: Bearer ..." if set
//	NOTIFY_MIN_SEVERITY   info|low|medium|high|critical (default high)
//	NOTIFY_ON_FAILURE     "false" to stay quiet about failed/refused scans
//	PUBLIC_URL            coordinator base URL for links, e.g.
//	                      https://web-coordinator.apps.blj.wtf
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

// Severities in ascending order.
var Severities = []string{"info", "low", "medium", "high", "critical"}

// Rank returns a severity's position in Severities, or -1.
func Rank(sev string) int {
	for i, s := range Severities {
		if s == sev {
			return i
		}
	}
	return -1
}

// Item is one finding in a notification.
type Item struct {
	Severity string `json:"severity"`
	Title    string `json:"title"`
	URL      string `json:"url"`
	Tool     string `json:"tool"`
}

// Event is what the webhook receives, and what ntfy messages are built from.
type Event struct {
	Kind      string         `json:"kind"` // "new_findings" | "scan_failed"
	JobID     string         `json:"job_id"`
	TargetURL string         `json:"target_url"`
	Link      string         `json:"link,omitempty"`
	Reason    string         `json:"reason,omitempty"`     // scan_failed
	NewCounts map[string]int `json:"new_counts,omitempty"` // severity -> count, at/above threshold
	NewTotal  int            `json:"new_total,omitempty"`  // all new findings, any severity
	Resolved  int            `json:"resolved,omitempty"`   // fixed since the previous scan
	Top       []Item         `json:"top,omitempty"`        // up to 10 most severe new findings
	MinSev    string         `json:"min_severity,omitempty"`
}

// Config is the parsed notification configuration.
type Config struct {
	NtfyURL      string
	NtfyToken    string
	WebhookURL   string
	WebhookToken string
	MinSeverity  string
	OnFailure    bool
	PublicURL    string
}

// Enabled reports whether any sink is configured.
func (c Config) Enabled() bool { return c.NtfyURL != "" || c.WebhookURL != "" }

// ConfigFromEnv reads and validates the environment.
func ConfigFromEnv() (Config, error) {
	c := Config{
		NtfyURL:     strings.TrimSpace(os.Getenv("NOTIFY_NTFY_URL")),
		WebhookURL:  strings.TrimSpace(os.Getenv("NOTIFY_WEBHOOK_URL")),
		MinSeverity: strings.ToLower(strings.TrimSpace(os.Getenv("NOTIFY_MIN_SEVERITY"))),
		OnFailure:   !strings.EqualFold(strings.TrimSpace(os.Getenv("NOTIFY_ON_FAILURE")), "false"),
		PublicURL:   strings.TrimRight(strings.TrimSpace(os.Getenv("PUBLIC_URL")), "/"),
	}
	var err error
	if c.NtfyToken, err = envOrFile("NOTIFY_NTFY_TOKEN"); err != nil {
		return c, err
	}
	if c.WebhookToken, err = envOrFile("NOTIFY_WEBHOOK_TOKEN"); err != nil {
		return c, err
	}
	if c.MinSeverity == "" {
		c.MinSeverity = "high"
	}
	if Rank(c.MinSeverity) < 0 {
		return c, fmt.Errorf("NOTIFY_MIN_SEVERITY must be one of %v", Severities)
	}
	for k, u := range map[string]string{"NOTIFY_NTFY_URL": c.NtfyURL, "NOTIFY_WEBHOOK_URL": c.WebhookURL} {
		if u != "" && !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
			return c, fmt.Errorf("%s must be an http(s) URL", k)
		}
	}
	return c, nil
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

// Notifier delivers events to the configured sinks.
type Notifier struct {
	cfg     Config
	client  *http.Client
	backoff []time.Duration
}

// New returns a Notifier. A disabled config yields a Notifier whose Send is a no-op.
func New(cfg Config) *Notifier {
	return &Notifier{
		cfg:     cfg,
		client:  &http.Client{Timeout: 10 * time.Second},
		backoff: []time.Duration{0, 2 * time.Second, 8 * time.Second},
	}
}

// Config returns the notifier's configuration.
func (n *Notifier) Config() Config { return n.cfg }

// Describe summarizes the configuration for the startup log (no secrets).
func (n *Notifier) Describe() string {
	if !n.cfg.Enabled() {
		return "off (no NOTIFY_NTFY_URL or NOTIFY_WEBHOOK_URL)"
	}
	var sinks []string
	if n.cfg.NtfyURL != "" {
		sinks = append(sinks, "ntfy "+n.cfg.NtfyURL)
	}
	if n.cfg.WebhookURL != "" {
		sinks = append(sinks, "webhook "+n.cfg.WebhookURL)
	}
	return fmt.Sprintf("%s; new findings >= %s; failures %v", strings.Join(sinks, ", "), n.cfg.MinSeverity, n.cfg.OnFailure)
}

// Link builds a UI link for a job, or "" without PUBLIC_URL.
func (n *Notifier) Link(jobID string) string {
	if n.cfg.PublicURL == "" {
		return ""
	}
	return n.cfg.PublicURL + "/ui/job.html?id=" + jobID
}

// Send delivers ev to every sink, retrying each a few times. It returns the
// first error per sink joined; callers log it, nothing is re-queued.
func (n *Notifier) Send(ctx context.Context, ev Event) error {
	if !n.cfg.Enabled() {
		return nil
	}
	var errs []string
	if n.cfg.NtfyURL != "" {
		if err := n.retry(ctx, func() error { return n.sendNtfy(ctx, ev) }); err != nil {
			errs = append(errs, "ntfy: "+err.Error())
		}
	}
	if n.cfg.WebhookURL != "" {
		if err := n.retry(ctx, func() error { return n.sendWebhook(ctx, ev) }); err != nil {
			errs = append(errs, "webhook: "+err.Error())
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

func (n *Notifier) retry(ctx context.Context, fn func() error) error {
	var err error
	for _, wait := range n.backoff {
		if wait > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
		}
		if err = fn(); err == nil {
			return nil
		}
		var perm permanent
		if errors.As(err, &perm) {
			return err
		}
	}
	return err
}

// permanent marks 4xx responses (bad token, bad topic): retrying won't help.
type permanent struct{ error }

func checkResponse(resp *http.Response) error {
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	err := fmt.Errorf("HTTP %d", resp.StatusCode)
	if resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests {
		return permanent{err}
	}
	return err
}

func (n *Notifier) sendWebhook(ctx context.Context, ev Event) error {
	body, _ := json.Marshal(ev)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.cfg.WebhookURL, bytes.NewReader(body))
	if err != nil {
		return permanent{err}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "web-coordinator")
	if n.cfg.WebhookToken != "" {
		req.Header.Set("Authorization", "Bearer "+n.cfg.WebhookToken)
	}
	resp, err := n.client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return checkResponse(resp)
}

func (n *Notifier) sendNtfy(ctx context.Context, ev Event) error {
	title, body, priority, tags := FormatNtfy(ev)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.cfg.NtfyURL, strings.NewReader(body))
	if err != nil {
		return permanent{err}
	}
	req.Header.Set("Title", title)
	req.Header.Set("Priority", priority)
	req.Header.Set("Tags", tags)
	req.Header.Set("Markdown", "yes")
	if ev.Link != "" {
		req.Header.Set("Click", ev.Link)
	}
	if n.cfg.NtfyToken != "" {
		req.Header.Set("Authorization", "Bearer "+n.cfg.NtfyToken)
	}
	resp, err := n.client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return checkResponse(resp)
}

// FormatNtfy renders an event as ntfy title, markdown body, priority and tags.
func FormatNtfy(ev Event) (title, body, priority, tags string) {
	host := ev.TargetURL
	if i := strings.Index(host, "://"); i >= 0 {
		host = strings.SplitN(host[i+3:], "/", 2)[0]
	}
	var b strings.Builder
	switch ev.Kind {
	case "scan_failed":
		title = "Scan failed: " + host
		priority, tags = "default", "x"
		fmt.Fprintf(&b, "%s\n\n%s", ev.TargetURL, ev.Reason)
	default:
		var parts []string
		top := ""
		for i := len(Severities) - 1; i >= 0; i-- {
			if c := ev.NewCounts[Severities[i]]; c > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", c, Severities[i]))
				if top == "" {
					top = Severities[i]
				}
			}
		}
		title = fmt.Sprintf("New findings on %s: %s", host, strings.Join(parts, ", "))
		switch top {
		case "critical":
			priority, tags = "urgent", "rotating_light"
		case "high":
			priority, tags = "high", "warning"
		default:
			priority, tags = "default", "mag"
		}
		fmt.Fprintf(&b, "%s\n\n", ev.TargetURL)
		for _, it := range ev.Top {
			fmt.Fprintf(&b, "- **%s** %s (%s)\n  %s\n", it.Severity, mdEscape(it.Title), it.Tool, it.URL)
		}
		if extra := ev.NewTotal - len(ev.Top); extra > 0 {
			fmt.Fprintf(&b, "\n…and %d more new finding(s).", extra)
		}
		if ev.Resolved > 0 {
			fmt.Fprintf(&b, "\n%d finding(s) resolved since the previous scan.", ev.Resolved)
		}
	}
	return title, strings.TrimSpace(b.String()), priority, tags
}

func mdEscape(s string) string {
	return strings.NewReplacer("*", `\*`, "_", `\_`, "`", "\\`", "[", `\[`).Replace(s)
}
