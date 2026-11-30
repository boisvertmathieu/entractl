package auth

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/boisvertmathieu/entractl/internal/config"
)

// Token is the cached sign-in state.
type Token struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	ExpiresAt    time.Time `json:"expires_at"`
	TenantID     string    `json:"tenant_id,omitempty"`
	Username     string    `json:"username,omitempty"`
	Name         string    `json:"name,omitempty"`
	ObjectID     string    `json:"object_id,omitempty"`
	ClientID     string    `json:"client_id,omitempty"`
	Cloud        string    `json:"cloud,omitempty"`
	Source       string    `json:"source,omitempty"` // "browser", "device", "az"
}

// Valid reports whether the access token is usable for at least two minutes.
func (t *Token) Valid() bool {
	return t != nil && t.AccessToken != "" && time.Until(t.ExpiresAt) > 2*time.Minute
}

// cacheDir returns the directory holding the token cache.
func cacheDir() string {
	if d := os.Getenv("ENTRACTL_CACHE_DIR"); d != "" {
		return d
	}
	if d := os.Getenv("XDG_CACHE_HOME"); d != "" {
		return filepath.Join(d, "entractl")
	}
	if os.Getenv("ENTRACTL_CONFIG_DIR") != "" {
		return config.Dir()
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return config.Dir()
	}
	return filepath.Join(home, ".cache", "entractl")
}

// CachePath returns the token cache file path.
func CachePath() string { return filepath.Join(cacheDir(), "token.json") }

func loadToken() (*Token, error) {
	b, err := os.ReadFile(CachePath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	t := &Token{}
	if err := json.Unmarshal(b, t); err != nil {
		return nil, nil // corrupt cache: behave as logged out
	}
	return t, nil
}

func saveToken(t *Token) error {
	if err := os.MkdirAll(cacheDir(), 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(t)
	if err != nil {
		return err
	}
	return config.WriteFileAtomic(CachePath(), b, 0o600)
}

// DeleteToken removes the token cache.
func DeleteToken() error {
	err := os.Remove(CachePath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// Claims extracts the payload of a JWT without verifying it. It is only used
// to display who is signed in; Graph validates the token.
func Claims(jwt string) map[string]any {
	parts := strings.Split(jwt, ".")
	if len(parts) < 2 {
		return nil
	}
	seg := strings.TrimRight(parts[1], "=")
	b, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return nil
	}
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return nil
	}
	return m
}

func claimStr(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k].(string); ok && v != "" {
			return v
		}
	}
	return ""
}

// fillIdentity populates identity fields from an ID token or access token.
func (t *Token) fillIdentity(jwts ...string) {
	for _, j := range jwts {
		c := Claims(j)
		if c == nil {
			continue
		}
		if t.TenantID == "" {
			t.TenantID = claimStr(c, "tid")
		}
		if t.Username == "" {
			t.Username = claimStr(c, "preferred_username", "upn", "unique_name", "email")
		}
		if t.Name == "" {
			t.Name = claimStr(c, "name")
		}
		if t.ObjectID == "" {
			t.ObjectID = claimStr(c, "oid")
		}
	}
}
