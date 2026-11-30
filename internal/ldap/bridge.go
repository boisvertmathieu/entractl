package ldap

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

//go:embed bridge.ps1
var bridgeScript string

// BridgeScript returns the PowerShell bridge as the single line sent to
// powershell.exe: comment lines dropped, statements joined with spaces.
func BridgeScript(server string) string {
	var parts []string
	parts = append(parts, "$global:entractlServer = '"+server+"';")
	for _, line := range strings.Split(bridgeScript, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts = append(parts, line)
	}
	return strings.Join(parts, " ")
}

// FindPowerShell returns the Windows PowerShell executable reachable from
// WSL, or "" if there is none. ENTRACTL_POWERSHELL overrides it.
func FindPowerShell() string {
	if p := os.Getenv("ENTRACTL_POWERSHELL"); p != "" {
		return p
	}
	if p, err := exec.LookPath("powershell.exe"); err == nil {
		return p
	}
	for _, p := range []string{
		"/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe",
		"/mnt/c/Program Files/PowerShell/7/pwsh.exe",
	} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

var serverRe = regexp.MustCompile(`^[A-Za-z0-9._:-]*$`)

// BridgeConfig configures the PowerShell bridge.
type BridgeConfig struct {
	PowerShell string // path to powershell.exe
	Server     string // optional DC or domain; empty lets Windows pick a DC
	Debug      func(format string, a ...any)
}

// Bridge runs LDAP searches through a Windows PowerShell process using ADSI,
// authenticated as the signed-in Windows user. One process serves all the
// requests of an entractl invocation.
type Bridge struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	out    *bufio.Reader
	stderr *limitedBuffer
	mu     sync.Mutex
	debug  func(string, ...any)
	server string
	info   *Info
}

// StartBridge starts powershell.exe and loads the bridge functions.
func StartBridge(ctx context.Context, cfg BridgeConfig) (*Bridge, error) {
	if cfg.PowerShell == "" {
		return nil, errors.New("powershell.exe not found: Windows integrated sign-in needs WSL with Windows interop (or set ldap_auth simple)")
	}
	if !serverRe.MatchString(cfg.Server) {
		return nil, fmt.Errorf("invalid ldap_server %q for Windows sign-in (host name or domain expected)", cfg.Server)
	}
	start := time.Now()
	cmd := exec.CommandContext(ctx, cfg.PowerShell, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", "-")
	if st, err := os.Stat("/mnt/c"); err == nil && st.IsDir() && strings.HasSuffix(strings.ToLower(cfg.PowerShell), ".exe") {
		cmd.Dir = "/mnt/c" // a Windows working directory avoids UNC path warnings
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	b := &Bridge{cmd: cmd, stdin: stdin, out: bufio.NewReaderSize(stdout, 64<<10), stderr: &limitedBuffer{max: 8 << 10}, debug: cfg.Debug, server: cfg.Server}
	cmd.Stderr = b.stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("cannot start %s: %w (is WSL interop enabled? otherwise use 'entractl config set ldap_auth simple')", cfg.PowerShell, err)
	}
	if _, err := io.WriteString(stdin, BridgeScript(cfg.Server)+"\n"); err != nil {
		b.Close()
		return nil, b.failure(err)
	}
	b.debugf("powershell bridge started: %s (%s)", cfg.PowerShell, time.Since(start).Round(time.Millisecond))
	return b, nil
}

func (b *Bridge) debugf(format string, a ...any) {
	if b.debug != nil {
		b.debug(format, a...)
	}
}

// failure builds an error from a broken pipe and whatever PowerShell printed.
func (b *Bridge) failure(err error) error {
	msg := strings.TrimSpace(b.stderr.String())
	if msg != "" {
		if i := strings.IndexAny(msg, "\r\n"); i > 0 && len(msg) > 400 {
			msg = msg[:i]
		}
		return fmt.Errorf("PowerShell bridge failed: %s", msg)
	}
	return fmt.Errorf("PowerShell bridge failed: %w", err)
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func unb64(s string) (string, error) {
	v, err := base64.StdEncoding.DecodeString(s)
	return string(v), err
}

// request sends one PowerShell command and collects the protocol lines up to
// the end marker.
func (b *Bridge) request(ctx context.Context, call string) ([]string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	line := "try { " + call + " } catch { 'ENTRACTL-ERR ' + $_ }; 'ENTRACTL-END'\n"
	if _, err := io.WriteString(b.stdin, line); err != nil {
		return nil, b.failure(err)
	}
	type result struct {
		lines []string
		err   error
	}
	ch := make(chan result, 1)
	go func() {
		var lines, noise []string
		for {
			l, err := b.out.ReadString('\n')
			l = strings.TrimRight(l, "\r\n")
			if err != nil {
				ch <- result{nil, b.failure(err)}
				return
			}
			switch {
			case l == "ENTRACTL-END":
				if len(lines) == 0 && len(noise) > 0 {
					ch <- result{nil, fmt.Errorf("PowerShell bridge: %s", strings.Join(noise, " "))}
					return
				}
				ch <- result{lines, nil}
				return
			case l == "ENTRACTL-CLM":
				ch <- result{nil, errors.New("PowerShell runs in Constrained Language Mode (AppLocker/WDAC policy), which blocks ADSI: use 'entractl config set ldap_auth simple' instead")}
				return
			case strings.HasPrefix(l, "ENTRACTL-ERR "):
				noise = append(noise, strings.TrimPrefix(l, "ENTRACTL-ERR "))
			case l == "D" || l == "M" || strings.HasPrefix(l, "E ") || strings.HasPrefix(l, "A ") || strings.HasPrefix(l, "I ") || strings.HasPrefix(l, "X "):
				lines = append(lines, l)
			case strings.TrimSpace(l) != "":
				noise = append(noise, strings.TrimSpace(l))
			}
		}
	}()
	select {
	case r := <-ch:
		return r.lines, r.err
	case <-ctx.Done():
		_ = b.cmd.Process.Kill()
		return nil, ctx.Err()
	}
}

// Info returns the default naming context, the DC and the Windows identity.
func (b *Bridge) Info(ctx context.Context) (*Info, error) {
	if b.info != nil {
		return b.info, nil
	}
	start := time.Now()
	lines, err := b.request(ctx, "entractlInfo")
	if err != nil {
		return nil, err
	}
	b.debugf("powershell bridge info (%s)", time.Since(start).Round(time.Millisecond))
	for _, l := range lines {
		if strings.HasPrefix(l, "X ") {
			msg, _ := unb64(l[2:])
			return nil, fmt.Errorf("cannot reach Active Directory from Windows: %s", strings.TrimSpace(msg))
		}
		if strings.HasPrefix(l, "I ") {
			f := strings.Fields(l[2:])
			if len(f) != 3 {
				return nil, errors.New("PowerShell bridge: malformed info reply")
			}
			info := &Info{Auth: "Windows integrated (Kerberos, current Windows session)"}
			info.BaseDN, _ = unb64(f[0])
			info.Server, _ = unb64(f[1])
			info.User, _ = unb64(f[2])
			b.info = info
			return info, nil
		}
	}
	return nil, errors.New("PowerShell bridge: no info reply")
}

var scopeNames = map[Scope]string{ScopeBase: "Base", ScopeOne: "OneLevel", ScopeSubtree: "Subtree"}

// Search runs a search through ADSI.
func (b *Bridge) Search(ctx context.Context, req *SearchRequest) ([]*Entry, bool, error) {
	if _, err := ParseFilter(req.Filter); err != nil {
		return nil, false, err
	}
	attrs := req.Attrs
	if len(attrs) > 0 && !containsFold(attrs, "distinguishedName") {
		attrs = append(append([]string{}, attrs...), "distinguishedName")
	}
	canon := map[string]string{}
	for _, a := range attrs {
		canon[strings.ToLower(a)] = a
	}
	call := fmt.Sprintf("entractlSearch '%s' %s %d '%s' '%s'", b64(req.Base), scopeNames[req.Scope], req.Limit, b64(req.Filter), b64(strings.Join(attrs, ",")))
	start := time.Now()
	lines, err := b.request(ctx, call)
	if err != nil {
		return nil, false, err
	}
	var out []*Entry
	var cur *Entry
	more := false
	for _, l := range lines {
		switch {
		case strings.HasPrefix(l, "X "):
			msg, _ := unb64(l[2:])
			return nil, false, bridgeError(strings.TrimSpace(msg))
		case l == "M":
			more = true
		case strings.HasPrefix(l, "E "):
			dn, err := unb64(l[2:])
			if err != nil {
				return nil, false, errors.New("PowerShell bridge: malformed entry")
			}
			cur = &Entry{DN: dn, Attrs: map[string][]string{}}
			out = append(out, cur)
		case strings.HasPrefix(l, "A ") && cur != nil:
			f := strings.SplitN(l[2:], " ", 3)
			if len(f) != 3 {
				return nil, false, errors.New("PowerShell bridge: malformed attribute")
			}
			v, err := unb64(f[2])
			if err != nil {
				return nil, false, errors.New("PowerShell bridge: malformed value")
			}
			name := CanonicalAttr(f[0], canon)
			cur.Attrs[name] = append(cur.Attrs[name], v)
		}
	}
	b.debugf("ldap search (powershell) base=%q filter=%s -> %d entries (%s)", req.Base, req.Filter, len(out), time.Since(start).Round(time.Millisecond))
	return out, more, nil
}

// bridgeError maps common ADSI messages to LDAP result errors.
func bridgeError(msg string) error {
	low := strings.ToLower(msg)
	switch {
	case strings.Contains(low, "0x80072030") || strings.Contains(low, "no such object") || strings.Contains(low, "aucun objet de ce type"):
		return &ResultError{Code: 32, Message: msg}
	case strings.Contains(low, "0x80005000") || strings.Contains(low, "server is not operational") || strings.Contains(low, "serveur n'est pas op"):
		return fmt.Errorf("cannot reach a domain controller from Windows (is the VPN connected?): %s", msg)
	}
	return fmt.Errorf("LDAP search failed: %s", msg)
}

// Close ends the PowerShell process.
func (b *Bridge) Close() error {
	_ = b.stdin.Close()
	done := make(chan struct{})
	go func() { _ = b.cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		_ = b.cmd.Process.Kill()
		<-done
	}
	return nil
}

func containsFold(list []string, s string) bool {
	for _, v := range list {
		if strings.EqualFold(v, s) {
			return true
		}
	}
	return false
}

// limitedBuffer keeps the first max bytes written to it.
type limitedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if room := l.max - l.buf.Len(); room > 0 {
		if len(p) > room {
			l.buf.Write(p[:room])
		} else {
			l.buf.Write(p)
		}
	}
	return len(p), nil
}

func (l *limitedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}
