package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func fakeJWT(claims map[string]any) string {
	b, _ := json.Marshal(claims)
	return "e30." + base64.RawURLEncoding.EncodeToString(b) + ".sig"
}

func newFakeAuthority(t *testing.T, polls *int32) *httptest.Server {
	t.Helper()
	idt := fakeJWT(map[string]any{"tid": "tenant-1", "preferred_username": "ada@example.com", "name": "Ada", "oid": "oid-1"})
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/devicecode"):
			io.WriteString(w, `{"device_code":"dc","user_code":"ABCD","verification_uri":"https://microsoft.com/devicelogin","expires_in":60,"interval":1,"message":"enter ABCD"}`)
		case strings.HasSuffix(r.URL.Path, "/token"):
			switch r.Form.Get("grant_type") {
			case "urn:ietf:params:oauth:grant-type:device_code":
				if atomic.AddInt32(polls, 1) < 2 {
					w.WriteHeader(400)
					io.WriteString(w, `{"error":"authorization_pending"}`)
					return
				}
				json.NewEncoder(w).Encode(map[string]any{"access_token": "at-device", "refresh_token": "rt", "expires_in": 3600, "id_token": idt})
			case "authorization_code":
				if r.Form.Get("code") != "the-code" || r.Form.Get("code_verifier") == "" {
					w.WriteHeader(400)
					io.WriteString(w, `{"error":"invalid_grant","error_description":"AADSTS1: bad code"}`)
					return
				}
				json.NewEncoder(w).Encode(map[string]any{"access_token": "at-browser", "refresh_token": "rt", "expires_in": 3600, "id_token": idt})
			case "refresh_token":
				if !strings.Contains(r.URL.Path, "/tenant-1/") {
					t.Errorf("refresh should use the home tenant, got %s", r.URL.Path)
				}
				if r.Form.Get("refresh_token") == "revoked" {
					w.WriteHeader(400)
					io.WriteString(w, `{"error":"invalid_grant","error_description":"AADSTS70043: expired\r\nTrace ID: x"}`)
					return
				}
				json.NewEncoder(w).Encode(map[string]any{"access_token": "at-refreshed", "expires_in": 3600})
			}
		default:
			http.NotFound(w, r)
		}
	}))
}

func newManager(t *testing.T, srv *httptest.Server) *Manager {
	t.Setenv("ENTRACTL_CACHE_DIR", t.TempDir())
	t.Setenv("ENTRACTL_AUTHORITY_URL", srv.URL)
	t.Setenv("ENTRACTL_ACCESS_TOKEN", "")
	return &Manager{Cloud: LookupCloud(""), HTTP: srv.Client()}
}

func TestDeviceFlowAndRefresh(t *testing.T) {
	var polls int32
	srv := newFakeAuthority(t, &polls)
	defer srv.Close()
	m := newManager(t, srv)
	var status strings.Builder
	tok, err := m.LoginDevice(context.Background(), &status)
	if err != nil {
		t.Fatal(err)
	}
	if tok.AccessToken != "at-device" || tok.TenantID != "tenant-1" || tok.Username != "ada@example.com" {
		t.Fatalf("unexpected token %+v", tok)
	}
	if !strings.Contains(status.String(), "ABCD") {
		t.Fatalf("device code message not shown: %q", status.String())
	}
	// A fresh manager reads the cache.
	m2 := &Manager{Cloud: m.Cloud, HTTP: srv.Client()}
	at, err := m2.AccessToken(context.Background(), false)
	if err != nil || at != "at-device" {
		t.Fatalf("cached token: %q %v", at, err)
	}
	// Forcing renews through the refresh token and keeps identity fields.
	at, err = m2.AccessToken(context.Background(), true)
	if err != nil || at != "at-refreshed" {
		t.Fatalf("refreshed token: %q %v", at, err)
	}
	c, _ := m2.Cached()
	if c.RefreshToken != "rt" || c.Username != "ada@example.com" {
		t.Fatalf("refresh lost state: %+v", c)
	}
}

func TestRefreshRevoked(t *testing.T) {
	var polls int32
	srv := newFakeAuthority(t, &polls)
	defer srv.Close()
	m := newManager(t, srv)
	if err := saveToken(&Token{AccessToken: "old", RefreshToken: "revoked", TenantID: "tenant-1", ExpiresAt: time.Now().Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	_, err := m.AccessToken(context.Background(), false)
	if err == nil || !strings.Contains(err.Error(), "entractl login") || strings.Contains(err.Error(), "Trace ID") {
		t.Fatalf("expected re-login error, got %v", err)
	}
}

func TestNotLoggedIn(t *testing.T) {
	var polls int32
	srv := newFakeAuthority(t, &polls)
	defer srv.Close()
	m := newManager(t, srv)
	if _, err := m.AccessToken(context.Background(), false); err != ErrNotLoggedIn {
		t.Fatalf("expected ErrNotLoggedIn, got %v", err)
	}
}

func TestBrowserFlow(t *testing.T) {
	var polls int32
	srv := newFakeAuthority(t, &polls)
	defer srv.Close()
	m := newManager(t, srv)
	defer func(f func(string) error) { openBrowser = f }(openBrowser)
	openBrowser = func(authURL string) error {
		u, _ := url.Parse(authURL)
		q := u.Query()
		if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
			t.Errorf("missing PKCE: %s", authURL)
		}
		if !strings.HasPrefix(q.Get("redirect_uri"), "http://localhost:") {
			t.Errorf("bad redirect %s", q.Get("redirect_uri"))
		}
		go func() {
			cb := strings.Replace(q.Get("redirect_uri"), "localhost", "127.0.0.1", 1) +
				"/?code=the-code&state=" + url.QueryEscape(q.Get("state"))
			resp, err := http.Get(cb)
			if err != nil {
				t.Errorf("callback: %v", err)
				return
			}
			resp.Body.Close()
		}()
		return nil
	}
	tok, err := m.LoginBrowser(context.Background(), "", io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if tok.AccessToken != "at-browser" || tok.Source != "browser" {
		t.Fatalf("unexpected token %+v", tok)
	}
}

func TestBrowserFlowRejectsBadState(t *testing.T) {
	var polls int32
	srv := newFakeAuthority(t, &polls)
	defer srv.Close()
	m := newManager(t, srv)
	defer func(f func(string) error) { openBrowser = f }(openBrowser)
	openBrowser = func(authURL string) error {
		u, _ := url.Parse(authURL)
		go func() {
			cb := strings.Replace(u.Query().Get("redirect_uri"), "localhost", "127.0.0.1", 1) + "/?code=the-code&state=forged"
			if resp, err := http.Get(cb); err == nil {
				resp.Body.Close()
			}
		}()
		return nil
	}
	if _, err := m.LoginBrowser(context.Background(), "", io.Discard); err == nil || !strings.Contains(err.Error(), "state") {
		t.Fatalf("expected state error, got %v", err)
	}
}

func TestClaims(t *testing.T) {
	c := Claims(fakeJWT(map[string]any{"tid": "x"}))
	if c["tid"] != "x" {
		t.Fatalf("claims: %v", c)
	}
	if Claims("garbage") != nil {
		t.Fatal("expected nil for invalid JWT")
	}
}
