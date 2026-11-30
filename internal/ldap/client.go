package ldap

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// TLS modes for native connections.
const (
	TLSLDAPS    = "ldaps"    // TLS from the start, port 636
	TLSStartTLS = "starttls" // plain connection upgraded with StartTLS, port 389
	TLSNone     = "none"     // no encryption (passwords travel in clear text)
)

const (
	oidPagedResults = "1.2.840.113556.1.4.319"
	oidStartTLS     = "1.3.6.1.4.1.1466.20037"
	oidWhoAmI       = "1.3.6.1.4.1.4203.1.11.3"
)

// pageSize is the number of entries requested per page (AD's MaxPageSize is 1000).
var pageSize = 500

// NativeConfig configures a native LDAP connection.
type NativeConfig struct {
	Server   string // host, host:port, ldap://host or ldaps://host; empty: DNS SRV discovery from Domain
	Domain   string // AD DNS domain used for discovery
	TLS      string // ldaps (default), starttls, none
	CAFile   string // extra PEM certificates to trust
	User     string // UPN, DOMAIN\user or DN
	Password func() (string, error)
	Timeout  time.Duration
	Debug    func(format string, a ...any)
	Warn     func(format string, a ...any)
}

// Conn is a native LDAPv3 connection.
type Conn struct {
	conn  net.Conn
	r     *bufio.Reader
	mu    sync.Mutex
	msgID int64
	debug func(string, ...any)
	host  string
	user  string
	auth  string
}

func (c *Conn) debugf(format string, a ...any) {
	if c.debug != nil {
		c.debug(format, a...)
	}
}

// Dial connects, optionally upgrades to TLS, and binds.
func Dial(ctx context.Context, cfg NativeConfig) (*Conn, error) {
	mode := strings.ToLower(cfg.TLS)
	if mode == "" {
		mode = TLSLDAPS
	}
	server := cfg.Server
	switch {
	case strings.HasPrefix(strings.ToLower(server), "ldaps://"):
		mode, server = TLSLDAPS, server[8:]
	case strings.HasPrefix(strings.ToLower(server), "ldap://"):
		if mode == TLSLDAPS {
			mode = TLSStartTLS
		}
		server = server[7:]
	}
	server = strings.TrimRight(server, "/")
	if mode != TLSLDAPS && mode != TLSStartTLS && mode != TLSNone {
		return nil, fmt.Errorf("invalid ldap_tls %q (ldaps, starttls, none)", cfg.TLS)
	}
	port := "636"
	if mode != TLSLDAPS {
		port = "389"
	}
	var targets []string
	if server != "" {
		if _, _, err := net.SplitHostPort(server); err == nil {
			targets = []string{server}
		} else {
			targets = []string{net.JoinHostPort(server, port)}
		}
	} else {
		if cfg.Domain == "" {
			return nil, errors.New("no domain controller configured: run 'entractl config set ldap_server <domain or DC host name>'")
		}
		_, srvs, err := net.DefaultResolver.LookupSRV(ctx, "ldap", "tcp", "dc._msdcs."+cfg.Domain)
		if err != nil || len(srvs) == 0 {
			return nil, fmt.Errorf("cannot find a domain controller for %s through DNS (%v): run 'entractl config set ldap_server <DC host name>'", cfg.Domain, err)
		}
		sort.SliceStable(srvs, func(i, j int) bool { return srvs[i].Priority < srvs[j].Priority })
		for _, s := range srvs {
			targets = append(targets, net.JoinHostPort(strings.TrimSuffix(s.Target, "."), port))
		}
	}
	tlsCfg, err := tlsConfig(cfg.CAFile)
	if err != nil {
		return nil, err
	}
	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	var lastErr error
	for _, addr := range targets {
		c, err := dialOne(ctx, addr, mode, tlsCfg, timeout, cfg.Debug)
		if err != nil {
			lastErr = err
			continue
		}
		if cfg.User == "" {
			c.Close()
			return nil, errors.New("no LDAP user configured: run 'entractl config set ldap_user <you@domain or DOMAIN\\you>'")
		}
		pw, err := cfg.Password()
		if err != nil {
			c.Close()
			return nil, err
		}
		if mode == TLSNone && cfg.Warn != nil {
			cfg.Warn("warning: ldap_tls is none: the password travels in clear text on the network")
		}
		if err := c.Bind(ctx, cfg.User, pw); err != nil {
			c.Close()
			return nil, err
		}
		c.user = cfg.User
		c.auth = "simple bind over " + map[string]string{TLSLDAPS: "LDAPS", TLSStartTLS: "StartTLS", TLSNone: "unencrypted LDAP"}[mode]
		return c, nil
	}
	return nil, lastErr
}

func tlsConfig(caFile string) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile == "" {
		return cfg, nil
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("ldap_ca_file: %w", err)
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("ldap_ca_file %s: no PEM certificate found", caFile)
	}
	cfg.RootCAs = pool
	return cfg, nil
}

func dialOne(ctx context.Context, addr, mode string, tlsCfg *tls.Config, timeout time.Duration, debug func(string, ...any)) (*Conn, error) {
	host, _, _ := net.SplitHostPort(addr)
	start := time.Now()
	d := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("cannot reach %s: %w", addr, err)
	}
	c := &Conn{conn: raw, r: bufio.NewReader(raw), debug: debug, host: host}
	tc := tlsCfg.Clone()
	tc.ServerName = host
	switch mode {
	case TLSLDAPS:
		if err := c.handshake(ctx, tc, timeout); err != nil {
			raw.Close()
			return nil, err
		}
	case TLSStartTLS:
		if _, err := c.extended(ctx, oidStartTLS, nil); err != nil {
			raw.Close()
			return nil, fmt.Errorf("StartTLS on %s: %w", addr, err)
		}
		if err := c.handshake(ctx, tc, timeout); err != nil {
			raw.Close()
			return nil, err
		}
	}
	c.debugf("ldap connect %s (%s) %s", addr, mode, time.Since(start).Round(time.Millisecond))
	return c, nil
}

func (c *Conn) handshake(ctx context.Context, cfg *tls.Config, timeout time.Duration) error {
	tc := tls.Client(c.conn, cfg)
	hctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := tc.HandshakeContext(hctx); err != nil {
		var ue x509.UnknownAuthorityError
		if errors.As(err, &ue) {
			return fmt.Errorf("TLS with %s: certificate signed by an unknown authority; add your corporate root CA (entractl config set ldap_ca_file <file.pem>, or install it in /usr/local/share/ca-certificates)", cfg.ServerName)
		}
		return fmt.Errorf("TLS with %s: %w", cfg.ServerName, err)
	}
	c.conn = tc
	c.r = bufio.NewReader(tc)
	return nil
}

// Close sends an unbind request and closes the connection.
func (c *Conn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.msgID++
	_ = c.conn.SetWriteDeadline(time.Now().Add(time.Second))
	_, _ = c.conn.Write(seq(tagSequence, berInt(tagInteger, c.msgID), tlv(0x42, nil)))
	return c.conn.Close()
}

// watch aborts blocking I/O when ctx is cancelled.
func (c *Conn) watch(ctx context.Context) func() {
	if dl, ok := ctx.Deadline(); ok {
		_ = c.conn.SetDeadline(dl)
	} else {
		_ = c.conn.SetDeadline(time.Time{})
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = c.conn.SetDeadline(time.Now())
		case <-done:
		}
	}()
	return func() { close(done) }
}

func (c *Conn) send(op []byte, controls ...[]byte) (int64, error) {
	c.msgID++
	parts := [][]byte{berInt(tagInteger, c.msgID), op}
	if len(controls) > 0 {
		parts = append(parts, seq(0xa0, controls...))
	}
	_, err := c.conn.Write(seq(tagSequence, parts...))
	return c.msgID, err
}

// response is a decoded LDAPMessage.
type response struct {
	op       element
	controls []element
}

func (c *Conn) recv(ctx context.Context, id int64) (*response, error) {
	for {
		msg, err := readMessage(c.r)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, fmt.Errorf("LDAP connection to %s: %w", c.host, err)
		}
		e, _, err := parseTLV(msg)
		if err != nil {
			return nil, err
		}
		kids, err := e.children()
		if err != nil || len(kids) < 2 {
			return nil, errBER
		}
		mid, err := kids[0].int()
		if err != nil {
			return nil, err
		}
		if mid == 0 && kids[1].tag == 0x78 { // notice of disconnection
			r, _ := parseResult(kids[1])
			if r != nil {
				return nil, r
			}
			return nil, errors.New("the server closed the LDAP connection")
		}
		if mid != id {
			continue
		}
		resp := &response{op: kids[1]}
		if len(kids) > 2 && kids[2].tag == 0xa0 {
			resp.controls, _ = kids[2].children()
		}
		return resp, nil
	}
}

// parseResult decodes an LDAPResult; nil means success.
func parseResult(op element) (*ResultError, []element) {
	kids, err := op.children()
	if err != nil || len(kids) < 3 {
		return &ResultError{Code: 2, Message: "malformed response"}, nil
	}
	code, _ := kids[0].int()
	if code == 0 {
		return nil, kids
	}
	return &ResultError{Code: int(code), Message: kids[2].str()}, kids
}

// Bind performs a simple bind.
func (c *Conn) Bind(ctx context.Context, user, password string) error {
	if password == "" {
		return errors.New("empty password: refusing an anonymous bind")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	defer c.watch(ctx)()
	start := time.Now()
	id, err := c.send(seq(0x60, berInt(tagInteger, 3), berStr(tagOctetString, user), berStr(0x80, password)))
	if err != nil {
		return err
	}
	resp, err := c.recv(ctx, id)
	if err != nil {
		return err
	}
	c.debugf("ldap bind %s %s", user, time.Since(start).Round(time.Millisecond))
	if resp.op.tag != 0x61 {
		return errBER
	}
	if re, _ := parseResult(resp.op); re != nil {
		return re
	}
	return nil
}

func (c *Conn) extended(ctx context.Context, oid string, value []byte) ([]byte, error) {
	defer c.watch(ctx)()
	parts := [][]byte{berStr(0x80, oid)}
	if value != nil {
		parts = append(parts, tlv(0x81, value))
	}
	id, err := c.send(seq(0x77, parts...))
	if err != nil {
		return nil, err
	}
	resp, err := c.recv(ctx, id)
	if err != nil {
		return nil, err
	}
	if resp.op.tag != 0x78 {
		return nil, errBER
	}
	re, kids := parseResult(resp.op)
	if re != nil {
		return nil, re
	}
	for _, k := range kids[3:] {
		if k.tag == 0x8b {
			return k.content, nil
		}
	}
	return nil, nil
}

// WhoAmI returns the bound identity (RFC 4532), e.g. "u:CORP\jdoe".
func (c *Conn) WhoAmI(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, err := c.extended(ctx, oidWhoAmI, nil)
	return string(v), err
}

// Search runs a paged search.
func (c *Conn) Search(ctx context.Context, req *SearchRequest) ([]*Entry, bool, error) {
	f, err := ParseFilter(req.Filter)
	if err != nil {
		return nil, false, err
	}
	fber := f.encode()
	attrs := make([][]byte, len(req.Attrs))
	for i, a := range req.Attrs {
		attrs[i] = berStr(tagOctetString, a)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	defer c.watch(ctx)()
	start := time.Now()
	var out []*Entry
	var cookie []byte
	more := false
	for {
		size := pageSize
		if req.Limit > 0 && req.Limit+1-len(out) < size {
			size = req.Limit + 1 - len(out)
		}
		op := seq(0x63,
			berStr(tagOctetString, req.Base),
			berInt(tagEnumerated, int64(req.Scope)),
			berInt(tagEnumerated, 0), // never dereference aliases
			berInt(tagInteger, 0),
			berInt(tagInteger, 0),
			berBool(tagBoolean, false),
			fber,
			seq(tagSequence, attrs...),
		)
		var ctrls [][]byte
		if req.Scope != ScopeBase {
			ctrls = append(ctrls, seq(tagSequence, berStr(tagOctetString, oidPagedResults),
				tlv(tagOctetString, seq(tagSequence, berInt(tagInteger, int64(size)), tlv(tagOctetString, cookie)))))
		}
		id, err := c.send(op, ctrls...)
		if err != nil {
			return nil, false, err
		}
		cookie = nil
	page:
		for {
			resp, err := c.recv(ctx, id)
			if err != nil {
				return nil, false, err
			}
			switch resp.op.tag {
			case 0x64: // SearchResultEntry
				e, err := parseEntry(resp.op)
				if err != nil {
					return nil, false, err
				}
				out = append(out, e)
			case 0x73: // SearchResultReference: referrals are not followed
			case 0x65: // SearchResultDone
				if re, _ := parseResult(resp.op); re != nil && re.Code != 4 {
					return nil, false, re
				} else if re != nil {
					more = true
				}
				cookie = pagedCookie(resp.controls)
				break page
			default:
				return nil, false, errBER
			}
		}
		if req.Limit > 0 && len(out) > req.Limit {
			out, more = out[:req.Limit], true
			break
		}
		if len(cookie) == 0 {
			break
		}
	}
	c.debugf("ldap search base=%q scope=%d filter=%s -> %d entries (%s)", req.Base, req.Scope, req.Filter, len(out), time.Since(start).Round(time.Millisecond))
	return out, more, nil
}

func parseEntry(op element) (*Entry, error) {
	kids, err := op.children()
	if err != nil || len(kids) != 2 {
		return nil, errBER
	}
	e := &Entry{DN: kids[0].str(), Attrs: map[string][]string{}}
	attrs, err := kids[1].children()
	if err != nil {
		return nil, err
	}
	for _, a := range attrs {
		pair, err := a.children()
		if err != nil || len(pair) != 2 {
			return nil, errBER
		}
		vals, err := pair[1].children()
		if err != nil {
			return nil, err
		}
		name := pair[0].str()
		for _, v := range vals {
			e.Attrs[name] = append(e.Attrs[name], v.str())
		}
	}
	return e, nil
}

func pagedCookie(ctrls []element) []byte {
	for _, ctl := range ctrls {
		kids, err := ctl.children()
		if err != nil || len(kids) < 2 || kids[0].str() != oidPagedResults {
			continue
		}
		val := kids[len(kids)-1]
		inner, _, err := parseTLV(val.content)
		if err != nil {
			return nil
		}
		parts, err := inner.children()
		if err != nil || len(parts) != 2 {
			return nil
		}
		return parts[1].content
	}
	return nil
}

// nativeDir adapts a Conn to the Directory interface.
type nativeDir struct {
	c *Conn
}

// DialDirectory connects natively and returns a Directory.
func DialDirectory(ctx context.Context, cfg NativeConfig) (Directory, error) {
	c, err := Dial(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return &nativeDir{c: c}, nil
}

func (d *nativeDir) Info(ctx context.Context) (*Info, error) {
	es, _, err := d.c.Search(ctx, &SearchRequest{Scope: ScopeBase, Filter: "(objectClass=*)", Attrs: []string{"defaultNamingContext", "dnsHostName"}})
	if err != nil {
		return nil, fmt.Errorf("reading RootDSE: %w", err)
	}
	info := &Info{Server: d.c.host, User: d.c.user, Auth: d.c.auth}
	if len(es) > 0 {
		info.BaseDN = es[0].First("defaultNamingContext")
		if h := es[0].First("dnsHostName"); h != "" {
			info.Server = h
		}
	}
	if who, err := d.c.WhoAmI(ctx); err == nil && who != "" {
		info.User = strings.TrimPrefix(who, "u:")
		if strings.HasPrefix(who, "dn:") {
			info.User = d.c.user
		}
	}
	return info, nil
}

func (d *nativeDir) Search(ctx context.Context, req *SearchRequest) ([]*Entry, bool, error) {
	return d.c.Search(ctx, req)
}

func (d *nativeDir) Close() error { return d.c.Close() }
