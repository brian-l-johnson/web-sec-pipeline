// Package allowlist decides which hosts the coordinator may scan.
//
// ALLOWED_TARGET_HOSTS is a comma-separated list of:
//
//	app.example.com     exactly that host
//	*.apps.example.com  any subdomain of apps.example.com (not the apex itself)
//	10.0.0.0/8          IP-literal targets inside that network
//	192.168.1.10        that IP literal
//
// Hostnames are matched by name, not by what they resolve to. An unset or
// empty list allows nothing: the coordinator refuses every scan until an
// operator states what is in bounds.
package allowlist

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
)

// ErrNotAllowed is wrapped by every refusal, so callers can map it to 403.
var ErrNotAllowed = errors.New("target not allowed")

// ErrNotConfigured is returned for every check when no allowlist is set.
var ErrNotConfigured = fmt.Errorf("%w: no ALLOWED_TARGET_HOSTS configured — all scans are refused", ErrNotAllowed)

// List is a parsed allowlist. The zero value allows nothing.
type List struct {
	exact    map[string]bool
	suffixes []string // ".apps.example.com"
	nets     []*net.IPNet
	raw      []string
}

// Parse parses an ALLOWED_TARGET_HOSTS value.
func Parse(spec string) (*List, error) {
	l := &List{exact: map[string]bool{}}
	for _, e := range strings.Split(spec, ",") {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" {
			continue
		}
		switch {
		case e == "*" || e == "*.":
			return nil, fmt.Errorf("allowlist entry %q would allow every host; list the hosts or networks you mean", e)
		case strings.HasPrefix(e, "*."):
			if strings.ContainsAny(e[2:], "*/: ") || !strings.Contains(e[2:], ".") {
				return nil, fmt.Errorf("allowlist entry %q: wildcard must look like *.example.com", e)
			}
			l.suffixes = append(l.suffixes, e[1:])
		case strings.Contains(e, "/"):
			_, n, err := net.ParseCIDR(e)
			if err != nil {
				return nil, fmt.Errorf("allowlist entry %q: %v", e, err)
			}
			if ones, _ := n.Mask.Size(); ones == 0 {
				return nil, fmt.Errorf("allowlist entry %q would allow every address", e)
			}
			l.nets = append(l.nets, n)
		default:
			if strings.ContainsAny(e, "*: ") && net.ParseIP(e) == nil {
				return nil, fmt.Errorf("allowlist entry %q: use a host name, *.domain, IP or CIDR (no ports or schemes)", e)
			}
			l.exact[strings.Trim(e, "[]")] = true
		}
		l.raw = append(l.raw, e)
	}
	return l, nil
}

// Configured reports whether any entry is set.
func (l *List) Configured() bool { return l != nil && len(l.raw) > 0 }

// String returns the normalized entries, for logging.
func (l *List) String() string {
	if !l.Configured() {
		return "(none — all scans refused)"
	}
	return strings.Join(l.raw, ",")
}

// AllowsHost reports whether a bare host (no port) is allowed.
func (l *List) AllowsHost(host string) bool {
	if !l.Configured() {
		return false
	}
	host = strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if host == "" {
		return false
	}
	if l.exact[host] {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		for _, n := range l.nets {
			if n.Contains(ip) {
				return true
			}
		}
		return false // wildcards are for names, never IP literals
	}
	for _, s := range l.suffixes {
		if strings.HasSuffix(host, s) {
			return true
		}
	}
	return false
}

// CheckURL returns nil if rawURL's host is allowed.
func (l *List) CheckURL(rawURL string) error {
	if !l.Configured() {
		return ErrNotConfigured
	}
	u, err := url.Parse(strings.TrimSuffix(strings.TrimSpace(rawURL), "*"))
	if err != nil || u.Hostname() == "" {
		return fmt.Errorf("%w: %q has no host", ErrNotAllowed, rawURL)
	}
	if !l.AllowsHost(u.Hostname()) {
		return fmt.Errorf("%w: host %q is not in ALLOWED_TARGET_HOSTS", ErrNotAllowed, u.Hostname())
	}
	return nil
}

// CheckScan validates a scan's target URL and every scope entry: scope can
// pull additional hosts into the crawl and both scanners.
func (l *List) CheckScan(targetURL string, scope []string) error {
	if err := l.CheckURL(targetURL); err != nil {
		return fmt.Errorf("target_url: %w", err)
	}
	for _, s := range scope {
		if strings.TrimSpace(s) == "" {
			continue
		}
		if err := l.CheckURL(s); err != nil {
			return fmt.Errorf("scope entry %q: %w", s, err)
		}
	}
	return nil
}
