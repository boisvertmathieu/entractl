package ldap_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/boisvertmathieu/entractl/internal/ldap"
	"github.com/boisvertmathieu/entractl/internal/ldap/ldaptest"
)

// When ENTRACTL_FAKE_POWERSHELL is set, the test binary acts as powershell.exe.
func TestMain(m *testing.M) {
	if os.Getenv("ENTRACTL_FAKE_POWERSHELL") == "1" {
		if err := ldaptest.Fixture().ServeBridge(os.Stdin, os.Stdout); err != nil {
			os.Exit(3)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestFilterRoundTrip(t *testing.T) {
	for _, s := range []string{
		"(cn=Jean)",
		"(&(objectCategory=person)(objectClass=user)(|(sAMAccountName=jdoe)(mail=j*@x.com)))",
		"(!(userAccountControl:1.2.840.113556.1.4.803:=2))",
		"(memberOf:1.2.840.113556.1.4.1941:=CN=Tremblay\\5c, Jean,DC=corp)",
		"(cn=*a*b*)",
		"(cn=x*)",
		"(mail=*)",
		"(pwdLastSet>=10)",
		"(cn=a\\2ab)",
	} {
		f, err := ldap.ParseFilter(s)
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		if got := f.String(); got != s {
			t.Fatalf("round trip: %s -> %s", s, got)
		}
	}
	if f, err := ldap.ParseFilter("department=Finances"); err != nil || f.String() != "(department=Finances)" {
		t.Fatalf("bare filter: %v %v", f, err)
	}
	for _, bad := range []string{"(cn=x", "(&(cn=x)", "cn", "(cn=\\zz)", "(c n=x)", "accountEnabled eq false"} {
		if _, err := ldap.ParseFilter(bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	if ldap.EscapeFilter(`a*(b)\`) != `a\2a\28b\29\5c` {
		t.Fatal("bad escaping")
	}
}

func TestValueHelpers(t *testing.T) {
	g := "01020304-0506-0708-090a-0b0c0d0e0f10"
	b, ok := ldap.GUIDBytes(g)
	if !ok || ldap.GUIDString(b) != g || b[0] != 4 {
		t.Fatalf("guid: %x", b)
	}
	sid := []byte{1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0xe9, 3, 0, 0}
	if s := ldap.SIDString(sid); s != "S-1-5-21-1-2-3-1001" {
		t.Fatalf("sid: %s", s)
	}
	if tm, ok := ldap.FileTime("116444736000000000"); !ok || tm.Unix() != 0 {
		t.Fatalf("filetime: %v", tm)
	}
	if tm, ok := ldap.FileTime("9223372036854775807"); !ok || !tm.IsZero() {
		t.Fatal("never should be zero")
	}
	if tm, ok := ldap.GeneralizedTime("20240131154500.0Z"); !ok || tm.Format(time.RFC3339) != "2024-01-31T15:45:00Z" {
		t.Fatalf("gentime: %v", tm)
	}
	if v := ldap.FirstRDNValue(`CN=Tremblay\, Jean,OU=Staff,DC=corp`); v != "Tremblay, Jean" {
		t.Fatalf("rdn: %q", v)
	}
	if v := ldap.FirstRDNValue(`CN=Caf\C3\A9,DC=corp`); v != "Café" {
		t.Fatalf("rdn hex: %q", v)
	}
	if ldap.DomainFromDN("DC=corp,DC=example,DC=com") != "corp.example.com" {
		t.Fatal("domain")
	}
	if c, s := ldap.GroupKind(-2147483646); c != "Security" || s != "Global" {
		t.Fatalf("group kind %s %s", c, s)
	}
}

func dial(t *testing.T, mode, password string) (*ldaptest.Server, ldap.Directory, error) {
	t.Helper()
	srv, err := ldaptest.NewServer(ldaptest.Fixture(), mode)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	cfg := ldap.NativeConfig{Server: srv.Addr, TLS: mode, User: "alovelace@corp.example.com",
		Password: func() (string, error) { return password, nil }}
	if srv.CAPEM != nil {
		ca := filepath.Join(t.TempDir(), "ca.pem")
		os.WriteFile(ca, srv.CAPEM, 0o600)
		cfg.CAFile = ca
	}
	d, err := ldap.DialDirectory(context.Background(), cfg)
	if err == nil {
		t.Cleanup(func() { d.Close() })
	}
	return srv, d, err
}

func TestNativeModes(t *testing.T) {
	for _, mode := range []string{"none", "ldaps", "starttls"} {
		t.Run(mode, func(t *testing.T) {
			_, d, err := dial(t, mode, "secret")
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			info, err := d.Info(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if info.BaseDN != "DC=corp,DC=example,DC=com" || info.User != `CORP\alovelace` || info.Server != "dc1.corp.example.com" {
				t.Fatalf("info: %+v", info)
			}
			es, more, err := d.Search(ctx, &ldap.SearchRequest{Base: info.BaseDN, Scope: ldap.ScopeSubtree,
				Filter: "(&(objectCategory=person)(objectClass=user))", Attrs: []string{"displayName", "objectGUID"}})
			if err != nil || more || len(es) != 4 {
				t.Fatalf("search: %d entries, more=%v, err=%v", len(es), more, err)
			}
			o := es[0].Object()
			if o["objectGUID"] == "" || o["distinguishedName"] == "" {
				t.Fatalf("object: %v", o)
			}
		})
	}
}

func TestNativeUntrustedCertificate(t *testing.T) {
	srv, err := ldaptest.NewServer(ldaptest.Fixture(), "ldaps")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	_, err = ldap.DialDirectory(context.Background(), ldap.NativeConfig{Server: srv.Addr, User: "x",
		Password: func() (string, error) { return "secret", nil }})
	if err == nil || !strings.Contains(err.Error(), "ldap_ca_file") {
		t.Fatalf("expected a CA hint, got %v", err)
	}
}

func TestNativeBadPassword(t *testing.T) {
	_, _, err := dial(t, "none", "wrong")
	if err == nil || !strings.Contains(err.Error(), "wrong user name or password") {
		t.Fatalf("got %v", err)
	}
}

func TestNativePagingAndLimit(t *testing.T) {
	defer ldap.SetPageSize(3)()
	srv, d, err := dial(t, "none", "secret")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	base := "DC=corp,DC=example,DC=com"
	es, more, err := d.Search(ctx, &ldap.SearchRequest{Base: base, Scope: ldap.ScopeSubtree, Filter: "(objectClass=*)", Limit: 3})
	if err != nil || len(es) != 3 || !more {
		t.Fatalf("limit: %d %v %v", len(es), more, err)
	}
	es, more, err = d.Search(ctx, &ldap.SearchRequest{Base: base, Scope: ldap.ScopeSubtree, Filter: "(objectClass=*)"})
	if err != nil || len(es) != 10 || more {
		t.Fatalf("all: %d %v %v", len(es), more, err)
	}
	if _, _, err := d.Search(ctx, &ldap.SearchRequest{Base: "CN=nope," + base, Scope: ldap.ScopeBase, Filter: "(objectClass=*)"}); !ldap.IsNoSuchObject(err) {
		t.Fatalf("expected noSuchObject, got %v", err)
	}
	if n := len(srv.Searches()); n != 7 { // limit: 2 pages (3+1), all: 4 pages, base: 1
		t.Fatalf("searches: %d", n)
	}
}

func TestBridgeScriptShape(t *testing.T) {
	s := ldap.BridgeScript("dc1.corp.example.com")
	if strings.ContainsAny(s, "\"\n\r") {
		t.Fatal("bridge script must be a single line without double quotes")
	}
	for _, r := range s {
		if r > 127 {
			t.Fatalf("non-ASCII character %q in bridge script", r)
		}
	}
	if strings.Count(s, "{") != strings.Count(s, "}") || strings.Count(s, "(") != strings.Count(s, ")") {
		t.Fatal("unbalanced braces or parentheses")
	}
	if strings.Count(s, "'")%2 != 0 {
		t.Fatal("unbalanced single quotes")
	}
	if !strings.HasPrefix(s, "$global:entractlServer = 'dc1.corp.example.com';") {
		t.Fatalf("unexpected start: %.60s", s)
	}
	if strings.Contains(s, " # ") {
		t.Fatal("comment left in joined script")
	}
}

func TestBridgeProtocol(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ENTRACTL_FAKE_POWERSHELL", "1")
	if _, err := ldap.StartBridge(context.Background(), ldap.BridgeConfig{PowerShell: exe, Server: "bad server"}); err == nil {
		t.Fatal("unsafe server name accepted")
	}
	b, err := ldap.StartBridge(context.Background(), ldap.BridgeConfig{PowerShell: exe})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	ctx := context.Background()
	info, err := b.Info(ctx)
	if err != nil || info.User != `CORP\alovelace` || info.BaseDN != "DC=corp,DC=example,DC=com" {
		t.Fatalf("info %+v %v", info, err)
	}
	es, more, err := b.Search(ctx, &ldap.SearchRequest{Base: info.BaseDN, Scope: ldap.ScopeSubtree,
		Filter: "(sAMAccountName=alovelace)", Attrs: []string{"sAMAccountName", "title", "objectSid", "whenCreated"}})
	if err != nil || more || len(es) != 1 {
		t.Fatalf("search: %v %v %v", es, more, err)
	}
	o := es[0].Object()
	if o["sAMAccountName"] != "alovelace" || o["title"] != "Ingénieure" || o["objectSid"] != "S-1-5-21-1-2-3-1002" || o["whenCreated"] != "2020-01-15T09:30:00Z" {
		t.Fatalf("object: %v", o)
	}
	es, more, err = b.Search(ctx, &ldap.SearchRequest{Base: info.BaseDN, Scope: ldap.ScopeSubtree, Filter: "(objectClass=*)", Limit: 2, Attrs: []string{"cn"}})
	if err != nil || len(es) != 2 || !more {
		t.Fatalf("limit: %d %v %v", len(es), more, err)
	}
	if _, _, err := b.Search(ctx, &ldap.SearchRequest{Base: info.BaseDN, Filter: "(cn=x"}); err == nil {
		t.Fatal("bad filter accepted")
	}
}
