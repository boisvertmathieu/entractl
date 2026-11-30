// Package auth implements OAuth 2.0 sign-in against Microsoft Entra ID with
// no external dependencies: authorization code + PKCE through the system
// browser (Windows browser when running in WSL), device code, refresh tokens,
// and reuse of an existing Azure CLI session.
package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrNotLoggedIn is returned when no usable credentials are available.
var ErrNotLoggedIn = errors.New("not logged in: run 'entractl login'")

// Manager hands out access tokens, refreshing them when needed.
type Manager struct {
	Cloud    Cloud
	ClientID string
	Tenant   string // configured tenant ("" = organizations)
	AuthMode string // "" or "az"
	HTTP     *http.Client
	Debug    func(format string, a ...any)

	mu  sync.Mutex
	tok *Token
}

func (m *Manager) debugf(format string, a ...any) {
	if m.Debug != nil {
		m.Debug(format, a...)
	}
}

func (m *Manager) clientID() string {
	if m.ClientID != "" {
		return m.ClientID
	}
	return DefaultClientID
}

func (m *Manager) loginTenant() string {
	if m.Tenant != "" {
		return m.Tenant
	}
	return "organizations"
}

// Cached returns the cached token, if any, without contacting Entra ID.
func (m *Manager) Cached() (*Token, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tok == nil {
		t, err := loadToken()
		if err != nil {
			return nil, err
		}
		m.tok = t
	}
	return m.tok, nil
}

// AccessToken returns a valid access token. If force is true the cached
// access token is discarded and a new one is obtained.
func (m *Manager) AccessToken(ctx context.Context, force bool) (string, error) {
	if v := os.Getenv("ENTRACTL_ACCESS_TOKEN"); v != "" {
		return v, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tok == nil {
		t, err := loadToken()
		if err != nil {
			return "", err
		}
		m.tok = t
	}
	if !force && m.tok.Valid() {
		return m.tok.AccessToken, nil
	}
	if m.AuthMode == "az" || (m.tok != nil && m.tok.Source == "az") {
		t, err := m.fromAzureCLI(ctx)
		if err != nil {
			return "", err
		}
		m.tok = t
		_ = saveToken(t)
		return t.AccessToken, nil
	}
	if m.tok == nil || m.tok.RefreshToken == "" {
		return "", ErrNotLoggedIn
	}
	t, err := m.refresh(ctx, m.tok)
	if err != nil {
		return "", err
	}
	m.tok = t
	if err := saveToken(t); err != nil {
		m.debugf("cannot save token cache: %v", err)
	}
	return t.AccessToken, nil
}

// tokenResponse is the token endpoint reply.
type tokenResponse struct {
	AccessToken  string      `json:"access_token"`
	RefreshToken string      `json:"refresh_token"`
	IDToken      string      `json:"id_token"`
	ExpiresIn    json.Number `json:"expires_in"`
	Error        string      `json:"error"`
	Description  string      `json:"error_description"`
	Interval     json.Number `json:"interval"`
}

// OAuthError is an error reply from the token endpoint.
type OAuthError struct {
	Code        string
	Description string
}

func (e *OAuthError) Error() string {
	d := e.Description
	if i := strings.IndexAny(d, "\r\n"); i >= 0 {
		d = d[:i]
	}
	if d == "" {
		return e.Code
	}
	return e.Code + ": " + d
}

func (m *Manager) endpoint(tenant, name string) string {
	return fmt.Sprintf("%s/%s/oauth2/v2.0/%s", m.Cloud.Authority, url.PathEscape(tenant), name)
}

func (m *Manager) postForm(ctx context.Context, endpoint string, form url.Values) (*tokenResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	start := time.Now()
	resp, err := m.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	m.debugf("POST %s -> %d (%s)", endpoint, resp.StatusCode, time.Since(start).Round(time.Millisecond))
	tr := &tokenResponse{}
	if err := json.Unmarshal(body, tr); err != nil {
		return nil, fmt.Errorf("unexpected response from %s (HTTP %d)", endpoint, resp.StatusCode)
	}
	if tr.Error != "" {
		return tr, &OAuthError{Code: tr.Error, Description: tr.Description}
	}
	if resp.StatusCode >= 300 || tr.AccessToken == "" {
		return nil, fmt.Errorf("token request failed (HTTP %d)", resp.StatusCode)
	}
	return tr, nil
}

func (m *Manager) newToken(tr *tokenResponse, source string, prev *Token) *Token {
	secs, _ := tr.ExpiresIn.Int64()
	if secs <= 0 {
		secs = 3600
	}
	t := &Token{
		AccessToken:  tr.AccessToken,
		RefreshToken: tr.RefreshToken,
		ExpiresAt:    time.Now().Add(time.Duration(secs) * time.Second),
		ClientID:     m.clientID(),
		Cloud:        m.Cloud.Name,
		Source:       source,
	}
	if prev != nil {
		if t.RefreshToken == "" {
			t.RefreshToken = prev.RefreshToken
		}
		t.TenantID, t.Username, t.Name, t.ObjectID = prev.TenantID, prev.Username, prev.Name, prev.ObjectID
		t.Source = prev.Source
	}
	t.fillIdentity(tr.IDToken, tr.AccessToken)
	return t
}

func (m *Manager) refresh(ctx context.Context, prev *Token) (*Token, error) {
	tenant := prev.TenantID
	if tenant == "" {
		tenant = m.loginTenant()
	}
	clientID := prev.ClientID
	if clientID == "" {
		clientID = m.clientID()
	}
	tr, err := m.postForm(ctx, m.endpoint(tenant, "token"), url.Values{
		"client_id":     {clientID},
		"grant_type":    {"refresh_token"},
		"refresh_token": {prev.RefreshToken},
		"scope":         {m.Cloud.Scope()},
	})
	if err != nil {
		var oe *OAuthError
		if errors.As(err, &oe) && (oe.Code == "invalid_grant" || oe.Code == "interaction_required") {
			return nil, fmt.Errorf("session expired or requires re-authentication (%s): run 'entractl login'", oe.Error())
		}
		return nil, err
	}
	return m.newToken(tr, prev.Source, prev), nil
}

// fromAzureCLI borrows a Graph token from an existing `az login` session.
func (m *Manager) fromAzureCLI(ctx context.Context) (*Token, error) {
	args := []string{"account", "get-access-token", "--resource", m.Cloud.Graph, "-o", "json"}
	if m.Tenant != "" && m.Tenant != "organizations" {
		args = append(args, "--tenant", m.Tenant)
	}
	start := time.Now()
	cmd := exec.CommandContext(ctx, "az", args...)
	cmd.Stderr = nil
	out, err := cmd.Output()
	m.debugf("az %s (%s)", strings.Join(args, " "), time.Since(start).Round(time.Millisecond))
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			msg := strings.TrimSpace(string(ee.Stderr))
			if msg == "" {
				msg = err.Error()
			}
			return nil, fmt.Errorf("azure CLI: %s", firstLine(msg))
		}
		return nil, fmt.Errorf("azure CLI not available: %w", err)
	}
	var r struct {
		AccessToken string      `json:"accessToken"`
		ExpiresOn   json.Number `json:"expires_on"`
		Tenant      string      `json:"tenant"`
	}
	if err := json.Unmarshal(out, &r); err != nil || r.AccessToken == "" {
		return nil, errors.New("azure CLI returned no access token")
	}
	t := &Token{AccessToken: r.AccessToken, TenantID: r.Tenant, Cloud: m.Cloud.Name, Source: "az", ExpiresAt: time.Now().Add(50 * time.Minute)}
	if s, err := strconv.ParseInt(r.ExpiresOn.String(), 10, 64); err == nil && s > 0 {
		t.ExpiresAt = time.Unix(s, 0)
	}
	t.fillIdentity(r.AccessToken)
	if c := Claims(r.AccessToken); c != nil {
		t.ClientID = claimStr(c, "appid", "azp")
	}
	return t, nil
}

// LoginAzureCLI switches to Azure CLI mode and validates it works.
func (m *Manager) LoginAzureCLI(ctx context.Context) (*Token, error) {
	t, err := m.fromAzureCLI(ctx)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.tok = t
	m.mu.Unlock()
	return t, saveToken(t)
}

func firstLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		return s[:i]
	}
	return s
}

func decodeJSON(r io.Reader, v any) error {
	return json.NewDecoder(io.LimitReader(r, 1<<20)).Decode(v)
}
