package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/boisvertmathieu/entractl/internal/ldap/ldaptest"
)

// When ENTRACTL_FAKE_POWERSHELL is set, the test binary stands in for
// powershell.exe and serves the bridge protocol from the fixture directory.
func TestMain(m *testing.M) {
	if os.Getenv("ENTRACTL_FAKE_POWERSHELL") == "1" {
		if err := ldaptest.Fixture().ServeBridge(os.Stdin, os.Stdout); err != nil {
			os.Exit(3)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

var ldapEnvKeys = []string{"ENTRACTL_BACKEND", "ENTRACTL_LDAP_SERVER", "ENTRACTL_LDAP_BASE", "ENTRACTL_LDAP_AUTH",
	"ENTRACTL_LDAP_TLS", "ENTRACTL_LDAP_USER", "ENTRACTL_LDAP_CA_FILE", "ENTRACTL_LDAP_PASSWORD_CMD",
	"ENTRACTL_LDAP_PASSWORD", "ENTRACTL_POWERSHELL", "ENTRACTL_FAKE_POWERSHELL"}

// setupLDAP configures the CLI for the LDAP backend, either through the
// (fake) PowerShell bridge or a native LDAPS connection to a fake server.
func setupLDAP(t *testing.T, auth string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("ENTRACTL_CONFIG_DIR", dir)
	t.Setenv("ENTRACTL_CACHE_DIR", dir)
	for _, k := range append(ldapEnvKeys, "ENTRACTL_OUTPUT", "ENTRACTL_TOP", "ENTRACTL_ACCESS_TOKEN") {
		t.Setenv(k, "")
	}
	t.Setenv("ENTRACTL_BACKEND", "ldap")
	t.Setenv("ENTRACTL_LDAP_AUTH", auth)
	switch auth {
	case "windows":
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("ENTRACTL_POWERSHELL", exe)
		t.Setenv("ENTRACTL_FAKE_POWERSHELL", "1")
	case "simple":
		srv, err := ldaptest.NewServer(ldaptest.Fixture(), "ldaps")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { srv.Close() })
		ca := filepath.Join(dir, "ca.pem")
		if err := os.WriteFile(ca, srv.CAPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("ENTRACTL_LDAP_SERVER", srv.Addr)
		t.Setenv("ENTRACTL_LDAP_CA_FILE", ca)
		t.Setenv("ENTRACTL_LDAP_USER", "alovelace@corp.example.com")
		t.Setenv("ENTRACTL_LDAP_PASSWORD", "secret")
	}
}

func eachAuth(t *testing.T, f func(t *testing.T)) {
	for _, auth := range []string{"windows", "simple"} {
		t.Run(auth, func(t *testing.T) {
			setupLDAP(t, auth)
			f(t)
		})
	}
}

func mustRun(t *testing.T, args ...string) string {
	t.Helper()
	out, errs, code := runCLI(t, args...)
	if code != 0 {
		t.Fatalf("entractl %s: exit %d\n%s", strings.Join(args, " "), code, errs)
	}
	return out
}

func TestLDAPUser(t *testing.T) {
	eachAuth(t, func(t *testing.T) {
		out := mustRun(t, "user", "ada", "lovelace")
		mustContain(t, out, "Ada Lovelace", "alovelace@corp.example.com", "Ingénieure", "manager:", "Alan Turing", "enabled:", "true", "groups (direct):")

		var u map[string]any
		if err := json.Unmarshal([]byte(mustRun(t, "user", "alovelace", "-o", "json")), &u); err != nil {
			t.Fatal(err)
		}
		m, _ := u["manager"].(map[string]any)
		if m == nil || m["displayName"] != "Alan Turing" || u["objectSid"] != "S-1-5-21-1-2-3-1002" || u["enabled"] != true {
			t.Fatalf("user JSON: %v", u)
		}
		for k := range u {
			if strings.HasPrefix(k, "_") {
				t.Fatalf("computed field %q leaked into JSON", k)
			}
		}
		mustContain(t, mustRun(t, "user", "me"), "Ada Lovelace")
		mustContain(t, mustRun(t, "user", "CORP\\ghopper"), "Grace Hopper", "false") // disabled account
		mustContain(t, mustRun(t, "user", "ghopper@example.com", "-s", "title"), "CTO")
		mustContain(t, mustRun(t, "user", "S-1-5-21-1-2-3-1004"), "Adam Smith")
		mustContain(t, mustRun(t, "user", "Turing, Alan"), "aturing")
	})
}

func TestLDAPUsersAndFilters(t *testing.T) {
	eachAuth(t, func(t *testing.T) {
		if out := mustRun(t, "users", "-c"); strings.TrimSpace(out) != "4" {
			t.Fatalf("users -c: %q", out)
		}
		if out := mustRun(t, "users", "-f", "(department=R&D)", "-c"); strings.TrimSpace(out) != "2" {
			t.Fatalf("filtered count: %q", out)
		}
		out := mustRun(t, "users", "ad")
		mustContain(t, out, "Ada Lovelace", "Adam Smith")
		out, errs, code := runCLI(t, "users", "-n", "2", "-o", "tsv")
		if code != 0 || len(strings.Split(strings.TrimSpace(out), "\n")) != 3 || !strings.HasPrefix(out, "distinguishedName\tdisplayName") {
			t.Fatalf("tsv: %d\n%s%s", code, out, errs)
		}
		mustContain(t, errs, "more available")
		_, errs, code = runCLI(t, "users", "-f", "accountEnabled eq false")
		if code != 2 || !strings.Contains(errs, "LDAP filter") {
			t.Fatalf("OData filter should be rejected with a hint: %d %s", code, errs)
		}
	})
}

func TestLDAPGroupsAndMembers(t *testing.T) {
	eachAuth(t, func(t *testing.T) {
		out := mustRun(t, "group", "Engineering")
		mustContain(t, out, "Security, global", "2 direct, 4 including nested", "Grace Hopper", "eng@example.com")

		out = mustRun(t, "members", "Engineering")
		mustContain(t, out, "Ada Lovelace", "group: Security, global", "Interns")
		if strings.Contains(out, "PC001") {
			t.Fatal("nested member listed without -t")
		}
		mustContain(t, mustRun(t, "members", "Engineering", "-t"), "Grace Hopper", "PC001", "computer")
		if out := mustRun(t, "members", "Engineering", "-t", "-c"); strings.TrimSpace(out) != "4" {
			t.Fatalf("nested count: %q", out)
		}
		// Primary group members are not in "member": they come from primaryGroupID.
		if out := mustRun(t, "members", "Domain Users", "-c"); strings.TrimSpace(out) != "4" {
			t.Fatalf("primary group members: %q", out)
		}
		out = mustRun(t, "memberof", "ghopper", "-t")
		mustContain(t, out, "Interns", "Engineering", "Domain Users")
		out = mustRun(t, "memberof", "ghopper", "-o", "json")
		if strings.Contains(out, "Engineering") || !strings.Contains(out, `"objectType":"group"`) {
			t.Fatalf("direct memberof: %s", out)
		}
		mustContain(t, mustRun(t, "owners", "Engineering"), "Grace Hopper")
		_, errs, code := runCLI(t, "members", "Dup")
		if code != 1 || !strings.Contains(errs, "2 groups match") {
			t.Fatalf("ambiguity: %d %s", code, errs)
		}
	})
}

func TestLDAPHierarchyDevicesFind(t *testing.T) {
	eachAuth(t, func(t *testing.T) {
		out := mustRun(t, "manager", "alovelace")
		mustContain(t, out, "Alan Turing", "Director")
		out = mustRun(t, "manager", "alovelace", "--chain", "-o", "json")
		var chain []map[string]any
		if err := json.Unmarshal([]byte(out), &chain); err != nil || len(chain) != 2 || chain[1]["sAMAccountName"] != "aturing" {
			t.Fatalf("chain: %s", out)
		}
		if _, errs, code := runCLI(t, "manager", "aturing"); code != 1 || !strings.Contains(errs, "no manager") {
			t.Fatalf("no manager: %s", errs)
		}
		mustContain(t, mustRun(t, "reports", "aturing"), "Ada Lovelace", "Grace Hopper")
		mustContain(t, mustRun(t, "device", "pc001"), "Windows 11 Enterprise", "pc001.corp.example.com")
		mustContain(t, mustRun(t, "devices"), "PC001")
		out = mustRun(t, "find", "ada", "-o", "json")
		mustContain(t, out, "Ada Lovelace", "Adam Smith", `"entractlType":"user"`)
		out = mustRun(t, "ldap", "(title=CTO)", "-s", "sAMAccountName,title")
		var rows []map[string]any
		if err := json.Unmarshal([]byte(out), &rows); err != nil || len(rows) != 1 || rows[0]["sAMAccountName"] != "ghopper" {
			t.Fatalf("raw ldap: %s", out)
		}
		mustContain(t, mustRun(t, "ldap", "(objectClass=group)", "-q", "base=OU=Other,DC=corp,DC=example,DC=com", "-c"), "1")
	})
}

func TestLDAPSessionAndUnavailable(t *testing.T) {
	eachAuth(t, func(t *testing.T) {
		out := mustRun(t, "whoami")
		mustContain(t, out, `CORP\alovelace`, "corp.example.com", "dc1.corp.example.com", "Ada Lovelace")
		_, errs, code := runCLI(t, "sps")
		if code != 1 || !strings.Contains(errs, "only in Entra ID") {
			t.Fatalf("sps: %d %s", code, errs)
		}
		if _, errs, code := runCLI(t, "get", "/me"); code != 1 || !strings.Contains(errs, "entractl ldap") {
			t.Fatalf("get: %d %s", code, errs)
		}
		// login --ldap makes LDAP the default backend, without any Graph token.
		t.Setenv("ENTRACTL_BACKEND", "")
		_, errs, code = runCLI(t, "login", "--ldap")
		if code != 0 || !strings.Contains(errs, "Connected to Active Directory corp.example.com") {
			t.Fatalf("login: %d %s", code, errs)
		}
		if out := mustRun(t, "config", "get", "backend"); strings.TrimSpace(out) != "ldap" {
			t.Fatalf("backend not saved: %q", out)
		}
		mustContain(t, mustRun(t, "user", "me"), "Ada Lovelace")
	})
}

func TestLDAPBadPassword(t *testing.T) {
	setupLDAP(t, "simple")
	t.Setenv("ENTRACTL_LDAP_PASSWORD", "nope")
	_, errs, code := runCLI(t, "user", "me")
	if code != 1 || !strings.Contains(errs, "wrong user name or password") {
		t.Fatalf("got %d %s", code, errs)
	}
}

func TestBlockedClientHint(t *testing.T) {
	err := &testErr{"invalid_grant: AADSTS53003: Access has been blocked by Conditional Access policies."}
	if h := blockedClientHint(err, ""); !strings.Contains(h, "entractl login --ldap") {
		t.Fatalf("hint: %q", h)
	}
	if h := blockedClientHint(err, "11111111-2222-3333-4444-555555555555"); h != "" {
		t.Fatal("no hint expected with a custom client id")
	}
}

type testErr struct{ s string }

func (e *testErr) Error() string { return e.s }
