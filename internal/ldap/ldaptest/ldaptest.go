// Package ldaptest provides an in-memory imitation of Active Directory for
// tests: an LDAP server speaking the subset of LDAPv3 that entractl uses, and
// a stand-in for the PowerShell bridge.
package ldaptest

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/boisvertmathieu/entractl/internal/ldap"
)

// Directory is a set of entries with a filter evaluator.
type Directory struct {
	BaseDN  string
	Server  string
	Entries []*ldap.Entry
	// NoANR makes (anr=...) unsupported, like a non-AD server.
	NoANR bool
}

// Fixture returns a small directory used by the tests.
func Fixture() *Directory {
	base := "DC=corp,DC=example,DC=com"
	d := &Directory{BaseDN: base, Server: "dc1.corp.example.com"}
	domSID := []byte{1, 4, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0}
	sid := func(rid uint32) string {
		b := append(append([]byte{}, domSID...), byte(rid), byte(rid>>8), byte(rid>>16), byte(rid>>24))
		b[1] = 5
		return string(b)
	}
	guid := func(n byte) string {
		g := make([]byte, 16)
		for i := range g {
			g[i] = n
		}
		return string(g)
	}
	user := func(cn, sam, given, sn, title, dept, mgr string, rid uint32, uac string) *ldap.Entry {
		a := map[string][]string{
			"objectClass": {"top", "person", "organizationalPerson", "user"}, "objectCategory": {"person"},
			"cn": {cn}, "name": {cn}, "displayName": {given + " " + sn}, "givenName": {given}, "sn": {sn},
			"sAMAccountName": {sam}, "userPrincipalName": {sam + "@corp.example.com"}, "mail": {sam + "@example.com"},
			"title": {title}, "department": {dept}, "userAccountControl": {uac}, "objectSid": {sid(rid)},
			"objectGUID": {guid(byte(rid))}, "primaryGroupID": {"513"}, "whenCreated": {"20200115093000.0Z"},
			"pwdLastSet": {"133000000000000000"}, "lastLogonTimestamp": {"0"},
			"msDS-User-Account-Control-Computed": {"0"},
		}
		if mgr != "" {
			a["manager"] = []string{mgr}
		}
		return &ldap.Entry{DN: "CN=" + strings.ReplaceAll(cn, ",", `\,`) + ",OU=Staff," + base, Attrs: a}
	}
	group := func(cn, desc, gt string, rid uint32, members ...string) *ldap.Entry {
		return &ldap.Entry{DN: "CN=" + cn + ",OU=Groups," + base, Attrs: map[string][]string{
			"objectClass": {"top", "group"}, "objectCategory": {"group"}, "cn": {cn}, "name": {cn},
			"sAMAccountName": {cn}, "description": {desc}, "groupType": {gt}, "member": members,
			"objectSid": {sid(rid)}, "objectGUID": {guid(byte(rid))},
		}}
	}
	groups := ",OU=Groups," + base
	alan := user("Turing, Alan", "aturing", "Alan", "Turing", "Director", "R&D", "", 1001, "512")
	ada := user("Ada Lovelace", "alovelace", "Ada", "Lovelace", "Ingénieure", "R&D", alan.DN, 1002, "512")
	grace := user("Grace Hopper", "ghopper", "Grace", "Hopper", "CTO", "IT", alan.DN, 1003, "514")
	ada2 := user("Adam Smith", "asmith", "Adam", "Smith", "Economist", "Finance", "", 1004, "512")
	pc := &ldap.Entry{DN: "CN=PC001,OU=Computers," + base, Attrs: map[string][]string{
		"objectClass": {"top", "person", "organizationalPerson", "user", "computer"}, "objectCategory": {"computer"},
		"cn": {"PC001"}, "name": {"PC001"}, "sAMAccountName": {"PC001$"}, "dNSHostName": {"pc001.corp.example.com"},
		"operatingSystem": {"Windows 11 Enterprise"}, "operatingSystemVersion": {"10.0 (22631)"},
		"userAccountControl": {"4096"}, "lastLogonTimestamp": {"133500000000000000"}, "objectGUID": {guid(77)},
	}}
	eng := group("Engineering", "Engineers", "-2147483646", 2001, ada.DN, "CN=Interns"+groups)
	eng.Attrs["managedBy"] = []string{grace.DN}
	eng.Attrs["mail"] = []string{"eng@example.com"}
	interns := group("Interns", "Summer interns", "-2147483646", 2002, grace.DN, pc.DN)
	dup1 := group("Dup", "first", "8", 2003)
	dup2 := group("Dup", "second", "8", 2004)
	dup2.DN = "CN=Dup,OU=Other," + base
	domainUsers := group("Domain Users", "All domain users", "-2147483646", 513)
	d.Entries = []*ldap.Entry{alan, ada, grace, ada2, pc, eng, interns, dup1, dup2, domainUsers}
	d.computeMemberOf()
	return d
}

func (d *Directory) computeMemberOf() {
	byDN := map[string]*ldap.Entry{}
	for _, e := range d.Entries {
		byDN[strings.ToLower(e.DN)] = e
		delete(e.Attrs, "memberOf")
	}
	for _, g := range d.Entries {
		for _, m := range g.Attrs["member"] {
			if e := byDN[strings.ToLower(m)]; e != nil {
				e.Attrs["memberOf"] = append(e.Attrs["memberOf"], g.DN)
			}
		}
	}
}

func (d *Directory) byDN(dn string) *ldap.Entry {
	for _, e := range d.Entries {
		if strings.EqualFold(e.DN, dn) {
			return e
		}
	}
	return nil
}

// Search evaluates a search against the directory.
func (d *Directory) Search(req *ldap.SearchRequest) ([]*ldap.Entry, error) {
	if req.Base == "" && req.Scope == ldap.ScopeBase {
		return []*ldap.Entry{{Attrs: map[string][]string{"defaultNamingContext": {d.BaseDN}, "dnsHostName": {d.Server}}}}, nil
	}
	f, err := ldap.ParseFilter(req.Filter)
	if err != nil {
		return nil, err
	}
	if req.Scope == ldap.ScopeBase && d.byDN(req.Base) == nil && !strings.EqualFold(req.Base, d.BaseDN) {
		return nil, &ldap.ResultError{Code: 32, Message: "0000208D: NameErr: DSID-03100241, problem 2001 (NO_OBJECT)"}
	}
	var out []*ldap.Entry
	for _, e := range d.Entries {
		if !inScope(e.DN, req.Base, req.Scope) {
			continue
		}
		ok, err := d.match(f, e)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, project(e, req.Attrs))
		}
	}
	return out, nil
}

func inScope(dn, base string, scope ldap.Scope) bool {
	dn, base = strings.ToLower(dn), strings.ToLower(base)
	switch scope {
	case ldap.ScopeBase:
		return dn == base
	case ldap.ScopeOne:
		i := strings.Index(dn, ",")
		return i >= 0 && dn[i+1:] == base
	}
	return dn == base || strings.HasSuffix(dn, ","+base)
}

func project(e *ldap.Entry, attrs []string) *ldap.Entry {
	out := &ldap.Entry{DN: e.DN, Attrs: map[string][]string{}}
	all := len(attrs) == 0
	for _, a := range attrs {
		if a == "*" {
			all = true
		}
	}
	for k, v := range e.Attrs {
		if len(v) == 0 {
			continue
		}
		keep := all
		for _, a := range attrs {
			if strings.EqualFold(a, k) {
				keep = true
			}
		}
		if keep {
			out.Attrs[k] = v
		}
	}
	return out
}

func (d *Directory) match(f *ldap.Filter, e *ldap.Entry) (bool, error) {
	switch f.Op {
	case ldap.OpAnd:
		for _, c := range f.Children {
			if ok, err := d.match(c, e); err != nil || !ok {
				return false, err
			}
		}
		return true, nil
	case ldap.OpOr:
		for _, c := range f.Children {
			if ok, err := d.match(c, e); err != nil || ok {
				return ok, err
			}
		}
		return false, nil
	case ldap.OpNot:
		ok, err := d.match(f.Children[0], e)
		return !ok, err
	case ldap.OpPresent:
		return strings.EqualFold(f.Attr, "objectClass") || len(e.Get(f.Attr)) > 0, nil
	case ldap.OpEqual, ldap.OpApprox:
		if strings.EqualFold(f.Attr, "anr") {
			if d.NoANR {
				return false, &ldap.ResultError{Code: 53, Message: "anr not supported"}
			}
			return anr(e, f.Value), nil
		}
		if strings.EqualFold(f.Attr, "objectSid") && strings.HasPrefix(f.Value, "S-") {
			return ldap.SIDString([]byte(e.First("objectSid"))) == f.Value, nil
		}
		for _, v := range e.Get(f.Attr) {
			if strings.EqualFold(v, f.Value) {
				return true, nil
			}
		}
		return false, nil
	case ldap.OpGreaterOrEqual, ldap.OpLessOrEqual:
		for _, v := range e.Get(f.Attr) {
			a, errA := strconv.ParseInt(v, 10, 64)
			b, errB := strconv.ParseInt(f.Value, 10, 64)
			var cmp int
			if errA == nil && errB == nil {
				cmp = map[bool]int{true: -1, false: 1}[a < b]
				if a == b {
					cmp = 0
				}
			} else {
				cmp = strings.Compare(strings.ToLower(v), strings.ToLower(f.Value))
			}
			if (f.Op == ldap.OpGreaterOrEqual && cmp >= 0) || (f.Op == ldap.OpLessOrEqual && cmp <= 0) {
				return true, nil
			}
		}
		return false, nil
	case ldap.OpSubstrings:
		re := "(?i)^" + regexp.QuoteMeta(f.Initial) + ".*"
		for _, a := range f.Any {
			re += regexp.QuoteMeta(a) + ".*"
		}
		re += regexp.QuoteMeta(f.Final) + "$"
		rx := regexp.MustCompile(re)
		for _, v := range e.Get(f.Attr) {
			if rx.MatchString(v) {
				return true, nil
			}
		}
		return false, nil
	case ldap.OpExtensible:
		if f.Rule == ldap.MatchingRuleInChain {
			switch strings.ToLower(f.Attr) {
			case "memberof":
				return d.inGroup(e.DN, f.Value, map[string]bool{}), nil
			case "member":
				return d.inGroup(f.Value, e.DN, map[string]bool{}), nil
			}
		}
		if f.Rule == "1.2.840.113556.1.4.803" { // bitwise AND
			want, _ := strconv.ParseInt(f.Value, 10, 64)
			got, _ := strconv.ParseInt(e.First(f.Attr), 10, 64)
			return got&want == want, nil
		}
		return false, &ldap.ResultError{Code: 18, Message: "unsupported matching rule"}
	}
	return false, nil
}

// inGroup reports whether dn is a (nested) member of group.
func (d *Directory) inGroup(dn, group string, seen map[string]bool) bool {
	g := d.byDN(group)
	if g == nil || seen[strings.ToLower(group)] {
		return false
	}
	seen[strings.ToLower(group)] = true
	for _, m := range g.Attrs["member"] {
		if strings.EqualFold(m, dn) || d.inGroup(dn, m, seen) {
			return true
		}
	}
	return false
}

func anr(e *ldap.Entry, q string) bool {
	q = strings.ToLower(strings.TrimSpace(q))
	pre := func(attr, p string) bool {
		for _, v := range e.Get(attr) {
			if strings.HasPrefix(strings.ToLower(v), p) {
				return true
			}
		}
		return false
	}
	for _, a := range []string{"displayName", "givenName", "sn", "sAMAccountName", "mail", "name", "proxyAddresses"} {
		if pre(a, q) {
			return true
		}
	}
	if i := strings.IndexByte(q, ' '); i > 0 {
		a, b := q[:i], strings.TrimSpace(q[i+1:])
		return (pre("givenName", a) && pre("sn", b)) || (pre("sn", a) && pre("givenName", b))
	}
	return false
}

// ServeBridge imitates the PowerShell bridge on the given streams: the first
// line is the script, then one request per line.
func (d *Directory) ServeBridge(in io.Reader, out io.Writer) error {
	r := bufio.NewReader(in)
	w := bufio.NewWriter(out)
	script, err := r.ReadString('\n')
	if err != nil {
		return err
	}
	if !strings.Contains(script, "function entractlSearch") {
		return fmt.Errorf("unexpected script")
	}
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	unb64 := func(s string) string { v, _ := base64.StdEncoding.DecodeString(s); return string(v) }
	searchRe := regexp.MustCompile(`entractlSearch '([^']*)' (\w+) (\d+) '([^']*)' '([^']*)'`)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return nil
		}
		switch {
		case strings.Contains(line, "entractlInfo"):
			fmt.Fprintf(w, "I %s %s %s\nD\n", b64(d.BaseDN), b64(d.Server), b64(`CORP\alovelace`))
		case searchRe.MatchString(line):
			m := searchRe.FindStringSubmatch(line)
			scope := map[string]ldap.Scope{"Base": ldap.ScopeBase, "OneLevel": ldap.ScopeOne, "Subtree": ldap.ScopeSubtree}[m[2]]
			limit, _ := strconv.Atoi(m[3])
			var attrs []string
			if a := unb64(m[5]); a != "" {
				attrs = strings.Split(a, ",")
			}
			res, err := d.Search(&ldap.SearchRequest{Base: unb64(m[1]), Scope: scope, Filter: unb64(m[4]), Attrs: attrs})
			if err != nil {
				fmt.Fprintf(w, "X %s\n", b64(err.Error()))
				break
			}
			for i, e := range res {
				if limit > 0 && i >= limit {
					fmt.Fprintln(w, "M")
					break
				}
				fmt.Fprintf(w, "E %s\n", b64(e.DN))
				keys := make([]string, 0, len(e.Attrs))
				for k := range e.Attrs {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					for _, v := range e.Attrs[k] {
						kind := "s"
						if k == "objectSid" || k == "objectGUID" {
							kind = "b"
						}
						// ADSI returns lower-case attribute names.
						fmt.Fprintf(w, "A %s %s %s\n", strings.ToLower(k), kind, b64(v))
					}
				}
			}
			fmt.Fprintln(w, "D")
		default:
			fmt.Fprintln(w, "ENTRACTL-ERR unknown command")
		}
		fmt.Fprintln(w, "ENTRACTL-END")
		w.Flush()
	}
}
