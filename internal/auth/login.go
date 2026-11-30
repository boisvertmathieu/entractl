package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// ErrNoBrowser is returned when no browser could be launched.
var ErrNoBrowser = errors.New("no browser available")

func randomString(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

type authResult struct {
	code string
	err  error
}

// LoginBrowser performs the authorization code flow with PKCE. The redirect
// lands on a loopback listener; under WSL2 the Windows browser reaches it
// through localhost forwarding.
func (m *Manager) LoginBrowser(ctx context.Context, loginHint string, status io.Writer) (*Token, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	listeners := []net.Listener{ln}
	// Some browsers resolve localhost to ::1 first; listen there too if possible.
	if ln6, err := net.Listen("tcp", "[::1]:"+strconv.Itoa(port)); err == nil {
		listeners = append(listeners, ln6)
	}
	redirect := fmt.Sprintf("http://localhost:%d", port)

	verifier := randomString(32)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	state := randomString(16)

	q := url.Values{
		"client_id":             {m.clientID()},
		"response_type":         {"code"},
		"redirect_uri":          {redirect},
		"response_mode":         {"query"},
		"scope":                 {m.Cloud.Scope()},
		"state":                 {state},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"prompt":                {"select_account"},
	}
	if loginHint != "" {
		q.Set("login_hint", loginHint)
		q.Del("prompt")
	}
	authURL := m.endpoint(m.loginTenant(), "authorize") + "?" + q.Encode()

	results := make(chan authResult, 1)
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second}
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		v := r.URL.Query()
		var res authResult
		switch {
		case v.Get("state") != state:
			res.err = errors.New("invalid state in redirect (possible CSRF); try again")
		case v.Get("error") != "":
			res.err = &OAuthError{Code: v.Get("error"), Description: v.Get("error_description")}
		case v.Get("code") == "":
			res.err = errors.New("no authorization code in redirect")
		default:
			res.code = v.Get("code")
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		msg := "Authentication complete. You can close this window and return to the terminal."
		if res.err != nil {
			msg = "Authentication failed: " + html.EscapeString(res.err.Error())
		}
		fmt.Fprintf(w, `<!doctype html><meta charset="utf-8"><title>entractl</title><body style="font-family:system-ui,sans-serif;margin:3em"><h2>entractl</h2><p>%s</p></body>`, msg)
		select {
		case results <- res:
		default:
		}
	})
	for _, l := range listeners {
		go srv.Serve(l) //nolint:errcheck
	}
	defer srv.Close()

	if err := openBrowser(authURL); err != nil {
		return nil, ErrNoBrowser
	}
	fmt.Fprintf(status, "Opening the browser for sign-in. If nothing happens, open this URL:\n\n  %s\n\nWaiting for authentication (Ctrl+C to cancel)...\n", authURL)

	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	var res authResult
	select {
	case res = <-results:
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, errors.New("timed out waiting for browser sign-in (try 'entractl login --device')")
		}
		return nil, ctx.Err()
	}
	if res.err != nil {
		return nil, res.err
	}
	tr, err := m.postForm(ctx, m.endpoint(m.loginTenant(), "token"), url.Values{
		"client_id":     {m.clientID()},
		"grant_type":    {"authorization_code"},
		"code":          {res.code},
		"redirect_uri":  {redirect},
		"code_verifier": {verifier},
		"scope":         {m.Cloud.Scope()},
	})
	if err != nil {
		return nil, err
	}
	return m.finishLogin(tr, "browser")
}

// LoginDevice performs the device code flow.
func (m *Manager) LoginDevice(ctx context.Context, status io.Writer) (*Token, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.endpoint(m.loginTenant(), "devicecode"),
		strings.NewReader(url.Values{"client_id": {m.clientID()}, "scope": {m.Cloud.Scope()}}.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := m.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var dc struct {
		DeviceCode      string `json:"device_code"`
		UserCode        string `json:"user_code"`
		VerificationURI string `json:"verification_uri"`
		ExpiresIn       int    `json:"expires_in"`
		Interval        int    `json:"interval"`
		Message         string `json:"message"`
		Error           string `json:"error"`
		Description     string `json:"error_description"`
	}
	if err := decodeJSON(resp.Body, &dc); err != nil {
		return nil, fmt.Errorf("device code request failed (HTTP %d)", resp.StatusCode)
	}
	if dc.Error != "" {
		return nil, &OAuthError{Code: dc.Error, Description: dc.Description}
	}
	if dc.Message != "" {
		fmt.Fprintln(status, dc.Message)
	} else {
		fmt.Fprintf(status, "To sign in, open %s and enter the code %s\n", dc.VerificationURI, dc.UserCode)
	}
	interval := time.Duration(dc.Interval) * time.Second
	if interval <= 0 {
		interval = 5 * time.Second
	}
	expires := dc.ExpiresIn
	if expires <= 0 {
		expires = 900
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(expires)*time.Second)
	defer cancel()
	for {
		select {
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return nil, errors.New("device code expired before sign-in completed")
			}
			return nil, ctx.Err()
		case <-time.After(interval):
		}
		tr, err := m.postForm(ctx, m.endpoint(m.loginTenant(), "token"), url.Values{
			"client_id":   {m.clientID()},
			"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
			"device_code": {dc.DeviceCode},
		})
		if err == nil {
			return m.finishLogin(tr, "device")
		}
		var oe *OAuthError
		if errors.As(err, &oe) {
			switch oe.Code {
			case "authorization_pending":
				continue
			case "slow_down":
				interval += 5 * time.Second
				continue
			}
		}
		return nil, err
	}
}

func (m *Manager) finishLogin(tr *tokenResponse, source string) (*Token, error) {
	t := m.newToken(tr, source, nil)
	m.mu.Lock()
	m.tok = t
	m.mu.Unlock()
	return t, saveToken(t)
}

// IsWSL reports whether we run under Windows Subsystem for Linux.
func IsWSL() bool {
	if os.Getenv("WSL_DISTRO_NAME") != "" || os.Getenv("WSL_INTEROP") != "" {
		return true
	}
	b, err := os.ReadFile("/proc/sys/kernel/osrelease")
	return err == nil && strings.Contains(strings.ToLower(string(b)), "microsoft")
}

// OpenBrowser opens url in the user's browser. Under WSL it opens the Windows
// default browser, which typically carries the user's single sign-on session.
func OpenBrowser(u string) error {
	var candidates [][]string
	if b := os.Getenv("BROWSER"); b != "" {
		candidates = append(candidates, []string{b})
	}
	switch {
	case runtime.GOOS == "darwin":
		candidates = append(candidates, []string{"open"})
	case IsWSL():
		candidates = append(candidates,
			[]string{"wslview"},
			[]string{"rundll32.exe", "url.dll,FileProtocolHandler"},
			[]string{"explorer.exe"},
			[]string{"powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "Start-Process"},
		)
	default:
		if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
			return ErrNoBrowser
		}
		candidates = append(candidates, []string{"xdg-open"}, []string{"sensible-browser"})
	}
	for _, c := range candidates {
		path, err := exec.LookPath(c[0])
		if err != nil {
			continue
		}
		arg := u
		if c[0] == "powershell.exe" {
			arg = "'" + strings.ReplaceAll(u, "'", "''") + "'"
		}
		cmd := exec.Command(path, append(c[1:], arg)...)
		cmd.Stdout, cmd.Stderr = nil, nil
		if err := cmd.Start(); err != nil {
			continue
		}
		go cmd.Wait() //nolint:errcheck
		return nil
	}
	return ErrNoBrowser
}

// openBrowser is replaced in tests.
var openBrowser = OpenBrowser
