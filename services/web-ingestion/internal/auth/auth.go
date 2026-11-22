// Package auth requires an API token for scan submissions.
//
// web-ingestion has no UI, so unlike the coordinator it only accepts
// "Authorization: Bearer <token>". Configuration matches the coordinator:
//
//	AUTH_MODE   "enabled" (default) or "disabled" (local dev only)
//	API_TOKENS  or API_TOKENS_FILE; "name:token" entries separated by commas
//	            or newlines, tokens >= 32 characters
package auth

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
)

const minTokenLen = 32

// Tokens maps sha256(token) to the token's name. A nil Tokens means auth is
// disabled.
type Tokens struct {
	disabled bool
	byHash   map[[32]byte]string
}

// FromEnv reads AUTH_MODE and API_TOKENS(_FILE).
func FromEnv() (*Tokens, error) {
	switch mode := strings.ToLower(strings.TrimSpace(os.Getenv("AUTH_MODE"))); mode {
	case "", "enabled":
	case "disabled":
		return &Tokens{disabled: true}, nil
	default:
		return nil, fmt.Errorf("AUTH_MODE must be enabled or disabled, got %q", mode)
	}
	spec := os.Getenv("API_TOKENS")
	if path := os.Getenv("API_TOKENS_FILE"); path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read API_TOKENS_FILE: %w", err)
		}
		spec = string(b)
	}
	t, err := Parse(spec)
	if err != nil {
		return nil, err
	}
	if len(t.byHash) == 0 {
		return nil, errors.New("API_TOKENS is empty (set AUTH_MODE=disabled only for local development)")
	}
	return t, nil
}

// Parse parses "name:token" entries.
func Parse(spec string) (*Tokens, error) {
	t := &Tokens{byHash: map[[32]byte]string{}}
	for _, line := range strings.FieldsFunc(spec, func(r rune) bool { return r == ',' || r == '\n' }) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, tok, ok := strings.Cut(line, ":")
		name, tok = strings.TrimSpace(name), strings.TrimSpace(tok)
		if !ok || name == "" {
			return nil, errors.New(`API_TOKENS entries must be "name:token"`)
		}
		if len(tok) < minTokenLen {
			return nil, fmt.Errorf("API token %q is shorter than %d characters", name, minTokenLen)
		}
		h := sha256.Sum256([]byte(tok))
		if _, dup := t.byHash[h]; dup {
			return nil, fmt.Errorf("API token %q duplicates another token", name)
		}
		t.byHash[h] = name
	}
	return t, nil
}

// Disabled reports AUTH_MODE=disabled.
func (t *Tokens) Disabled() bool { return t.disabled }

// Count is the number of configured tokens.
func (t *Tokens) Count() int { return len(t.byHash) }

// lookup returns the token name for an Authorization header, or "".
func (t *Tokens) lookup(header string) string {
	scheme, tok, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	h := sha256.Sum256([]byte(strings.TrimSpace(tok)))
	for known, name := range t.byHash {
		if subtle.ConstantTimeCompare(known[:], h[:]) == 1 {
			return name
		}
	}
	return ""
}

// Require wraps a handler so it only runs for a valid token.
func (t *Tokens) Require(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if t.disabled {
			next(w, r)
			return
		}
		name := t.lookup(r.Header.Get("Authorization"))
		if name == "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="web-ingestion"`)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "valid API token required"})
			return
		}
		slog.Info("audit", "token", name, "method", r.Method, "path", r.URL.Path)
		next(w, r)
	}
}
