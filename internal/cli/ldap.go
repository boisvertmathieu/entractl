package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/boisvertmathieu/entractl/internal/config"
	"github.com/boisvertmathieu/entractl/internal/graph"
	"github.com/boisvertmathieu/entractl/internal/ldap"
	"github.com/boisvertmathieu/entractl/internal/output"
)

// This file implements the commands for the LDAP backend, which queries
// on-premises Active Directory directly (like AD Explorer or Get-ADUser)
// without Microsoft Graph, Azure CLI or any other Azure service.

// ldapKind describes an Active Directory object type.
type ldapKind struct {
	name, plural string
	class        string // LDAP filter selecting the object type
	attrs        []string
	fields       []string // TSV/CSV columns for lists
	table        []output.Col
	detail       []output.Field
}

var ldapUserKind = &ldapKind{
	name: "user", plural: "users",
	class:  "(&(objectCategory=person)(objectClass=user))",
	attrs:  []string{"displayName", "name", "sAMAccountName", "userPrincipalName", "mail", "title", "department", "userAccountControl"},
	fields: []string{"distinguishedName", "displayName", "sAMAccountName", "userPrincipalName", "mail", "title", "department", "enabled"},
	table: []output.Col{
		{Header: "NAME", Field: "_name"},
		{Header: "LOGIN", Field: "sAMAccountName"},
		{Header: "UPN", Field: "userPrincipalName"},
		{Header: "TITLE", Field: "title"},
		{Header: "DEPARTMENT", Field: "department"},
		{Header: "ENABLED", Field: "enabled"},
	},
	detail: fields(
		"displayName", "givenName", "sn|surname", "sAMAccountName", "userPrincipalName", "mail", "title", "department",
		"company", "physicalDeliveryOfficeName|office", "employeeID", "employeeNumber", "employeeType",
		"manager.displayName|manager", "manager.userPrincipalName|manager UPN", "telephoneNumber", "mobile",
		"streetAddress", "l|city", "st|state", "postalCode", "co|country", "description", "enabled", "lockedOut|locked out",
		"passwordExpired|password expired", "pwdLastSet|password last set", "lastLogonTimestamp|last logon (approx.)",
		"accountExpires|account expires", "whenCreated|created", "whenChanged|changed", "_groups|groups (direct)",
		"distinguishedName", "objectGUID", "objectSid", "proxyAddresses",
	),
}

var ldapGroupKind = &ldapKind{
	name: "group", plural: "groups",
	class:  "(objectClass=group)",
	attrs:  []string{"name", "displayName", "sAMAccountName", "mail", "description", "groupType"},
	fields: []string{"distinguishedName", "name", "sAMAccountName", "groupCategory", "groupScope", "mail", "description"},
	table: []output.Col{
		{Header: "NAME", Field: "_name"},
		{Header: "TYPE", Field: "_type"},
		{Header: "MAIL", Field: "mail"},
		{Header: "DESCRIPTION", Field: "description"},
	},
	detail: fields(
		"name", "sAMAccountName", "description", "_type|type", "mail", "_members|members", "_owners|managed by",
		"info|notes", "whenCreated|created", "whenChanged|changed", "distinguishedName", "objectGUID", "objectSid",
		"proxyAddresses",
	),
}

var ldapComputerKind = &ldapKind{
	name: "device", plural: "devices",
	class:  "(objectClass=computer)",
	attrs:  []string{"name", "dNSHostName", "operatingSystem", "operatingSystemVersion", "userAccountControl", "lastLogonTimestamp"},
	fields: []string{"distinguishedName", "name", "dNSHostName", "operatingSystem", "operatingSystemVersion", "enabled", "lastLogonTimestamp"},
	table: []output.Col{
		{Header: "NAME", Field: "_name"},
		{Header: "OS", Field: "operatingSystem"},
		{Header: "VERSION", Field: "operatingSystemVersion"},
		{Header: "ENABLED", Field: "enabled"},
		{Header: "LAST LOGON", Field: "lastLogonTimestamp"},
	},
	detail: fields(
		"name", "dNSHostName", "sAMAccountName", "operatingSystem", "operatingSystemVersion", "description", "location",
		"enabled", "_owners|managed by", "lastLogonTimestamp|last logon (approx.)", "pwdLastSet|password last set",
		"whenCreated|created", "whenChanged|changed", "distinguishedName", "objectGUID", "objectSid", "servicePrincipalName",
	),
}

var ldapMemberAttrs = []string{"name", "displayName", "objectClass", "sAMAccountName", "userPrincipalName", "mail", "title", "groupType", "userAccountControl", "dNSHostName"}

var ldapMemberCols = []output.Col{
	{Header: "NAME", Field: "_name"},
	{Header: "TYPE", Field: "_type"},
	{Header: "LOGIN", Field: "sAMAccountName"},
	{Header: "UPN / MAIL", Field: "_ident"},
	{Header: "TITLE", Field: "title"},
}

var ldapMemberFields = []string{"distinguishedName", "objectType", "name", "displayName", "sAMAccountName", "userPrincipalName", "mail", "title"}

// useLDAP reports whether commands go to Active Directory over LDAP.
func (a *App) useLDAP() bool {
	return a.Opts.LDAP || (a.Cfg != nil && a.Cfg.Backend == "ldap")
}

func (a *App) debugf(format string, args ...any) {
	if a.Opts.Debug {
		fmt.Fprintf(a.Stderr, "debug: "+format+"\n", args...)
	}
}

func (a *App) ldapAuthMode() string {
	if a.Cfg.LDAPAuth != "" {
		return a.Cfg.LDAPAuth
	}
	if ldap.FindPowerShell() != "" {
		return "windows"
	}
	return "simple"
}

// directory connects to Active Directory on first use.
func (a *App) directory(ctx context.Context) (ldap.Directory, error) {
	if a.ldapDir != nil {
		return a.ldapDir, nil
	}
	var d ldap.Directory
	var err error
	if a.ldapAuthMode() == "windows" {
		d, err = ldap.StartBridge(ctx, ldap.BridgeConfig{PowerShell: ldap.FindPowerShell(), Server: a.Cfg.LDAPServer, Debug: a.debugFunc()})
	} else {
		user := a.Cfg.LDAPUser
		if a.Opts.User != "" {
			user = a.Opts.User
		}
		domain := ""
		if i := strings.LastIndexByte(user, '@'); i >= 0 {
			domain = user[i+1:]
		}
		d, err = ldap.DialDirectory(ctx, ldap.NativeConfig{
			Server: a.Cfg.LDAPServer, Domain: domain, TLS: a.Cfg.LDAPTLS, CAFile: a.Cfg.LDAPCAFile, User: user,
			Password: a.ldapPassword(user), Debug: a.debugFunc(),
			Warn: func(f string, args ...any) { fmt.Fprintf(a.Stderr, f+"\n", args...) },
		})
	}
	if err != nil {
		return nil, err
	}
	info, err := d.Info(ctx)
	if err != nil {
		d.Close()
		return nil, err
	}
	a.ldapDir, a.ldapInfo = d, info
	a.ldapBase = a.Cfg.LDAPBase
	if a.ldapBase == "" {
		a.ldapBase = info.BaseDN
	}
	if a.ldapBase == "" {
		d.Close()
		a.ldapDir = nil
		return nil, errors.New("cannot determine the search base: run 'entractl config set ldap_base DC=corp,DC=example,DC=com'")
	}
	return d, nil
}

func (a *App) debugFunc() func(string, ...any) {
	if !a.Opts.Debug {
		return nil
	}
	return a.debugf
}

func (a *App) closeLDAP() {
	if a.ldapDir != nil {
		a.ldapDir.Close()
		a.ldapDir = nil
	}
}

// ldapPassword returns the password source for a simple bind.
func (a *App) ldapPassword(user string) func() (string, error) {
	return func() (string, error) {
		if v := os.Getenv("ENTRACTL_LDAP_PASSWORD"); v != "" {
			return v, nil
		}
		if c := a.Cfg.LDAPPasswordCmd; c != "" {
			out, err := exec.Command("sh", "-c", c).Output()
			if err != nil {
				return "", fmt.Errorf("ldap_password_cmd failed: %w", err)
			}
			return strings.TrimRight(string(out), "\r\n"), nil
		}
		return readPassword(fmt.Sprintf("Active Directory password for %s: ", user))
	}
}

// search runs a subtree search under the base DN.
func (a *App) search(ctx context.Context, filter string, attrs []string, limit int) ([]*ldap.Entry, bool, error) {
	d, err := a.directory(ctx)
	if err != nil {
		return nil, false, err
	}
	return d.Search(ctx, &ldap.SearchRequest{Base: a.ldapBase, Scope: ldap.ScopeSubtree, Filter: filter, Attrs: attrs, Limit: limit})
}

// read fetches one entry by DN.
func (a *App) read(ctx context.Context, dn string, attrs []string) (*ldap.Entry, error) {
	d, err := a.directory(ctx)
	if err != nil {
		return nil, err
	}
	es, _, err := d.Search(ctx, &ldap.SearchRequest{Base: dn, Scope: ldap.ScopeBase, Filter: "(objectClass=*)", Attrs: attrs})
	if err != nil {
		if ldap.IsNoSuchObject(err) {
			return nil, fmt.Errorf("object %q not found", dn)
		}
		return nil, err
	}
	if len(es) == 0 {
		return nil, fmt.Errorf("object %q not found", dn)
	}
	return es[0], nil
}

func and(filters ...string) string {
	var parts []string
	for _, f := range filters {
		if f != "" {
			parts = append(parts, f)
		}
	}
	switch len(parts) {
	case 0:
		return "(objectClass=*)"
	case 1:
		return parts[0]
	}
	return "(&" + strings.Join(parts, "") + ")"
}

// userFilter validates the -f option as an LDAP filter.
func (a *App) userFilter() (string, error) {
	if a.Opts.Filter == "" {
		return "", nil
	}
	f, err := ldap.ParseFilter(a.Opts.Filter)
	if err != nil {
		return "", usagef("%v (with the LDAP backend, -f takes an LDAP filter such as '(department=Finance)')", err)
	}
	return f.String(), nil
}

func ldapAttrs(a *App, def []string) []string {
	if len(a.Opts.Select) > 0 {
		return a.Opts.Select
	}
	return def
}

// toObjects converts entries, adds display fields and sorts them.
func (a *App) toObjects(es []*ldap.Entry) []graph.Object {
	rows := make([]graph.Object, len(es))
	for i, e := range es {
		rows[i] = ldapObject(e)
	}
	key, desc := "_name", false
	if ob := strings.TrimSpace(a.Opts.OrderBy); ob != "" {
		f := strings.Fields(ob)
		key = strings.TrimPrefix(f[0], "-")
		desc = strings.HasPrefix(f[0], "-") || (len(f) > 1 && strings.EqualFold(f[1], "desc"))
	}
	sort.SliceStable(rows, func(i, j int) bool {
		x := strings.ToLower(output.Format(rows[i][key], false))
		y := strings.ToLower(output.Format(rows[j][key], false))
		if desc {
			return x > y
		}
		return x < y
	})
	return rows
}

func ldapObject(e *ldap.Entry) graph.Object {
	o := e.Object()
	name := e.First("displayName")
	if name == "" {
		name = e.First("name")
	}
	if name == "" {
		name = e.First("cn")
	}
	if name == "" {
		name = ldap.FirstRDNValue(e.DN)
	}
	o["_name"] = name
	t, _ := o["objectType"].(string)
	o["_type"] = t
	if cat, ok := o["groupCategory"].(string); ok {
		label := groupLabel(cat, str(o, "groupScope"))
		if t == "group" {
			o["_type"] = "group: " + label
		}
		o["_typeShort"] = label
	}
	for _, k := range []string{"userPrincipalName", "mail", "dNSHostName"} {
		if v := e.First(k); v != "" {
			o["_ident"] = v
			break
		}
	}
	return o
}

func groupLabel(cat, scope string) string {
	s := map[string]string{"Global": "global", "DomainLocal": "domain local", "Universal": "universal", "BuiltinLocal": "builtin"}[scope]
	if s == "" {
		return cat
	}
	return cat + ", " + s
}

var sidRe = regexp.MustCompile(`^S-1-\d+(-\d+)+$`)

func looksLikeDN(q string) bool {
	l := strings.ToLower(q)
	return strings.Contains(q, ",") && (strings.HasPrefix(l, "cn=") || strings.HasPrefix(l, "ou=") || strings.HasPrefix(l, "uid="))
}

// meFilter selects the account of the signed-in user.
func (a *App) meFilter(ctx context.Context) (string, error) {
	if _, err := a.directory(ctx); err != nil {
		return "", err
	}
	u := a.ldapInfo.User
	if i := strings.LastIndexByte(u, '\\'); i >= 0 {
		return "(sAMAccountName=" + ldap.EscapeFilter(u[i+1:]) + ")", nil
	}
	if strings.Contains(u, "@") {
		return "(userPrincipalName=" + ldap.EscapeFilter(u) + ")", nil
	}
	if looksLikeDN(u) {
		return "(distinguishedName=" + ldap.EscapeFilter(u) + ")", nil
	}
	return "", errors.New("cannot tell which account is signed in; use your user name instead of 'me'")
}

// ldapResolve finds exactly one object of kind k matching q, or returns
// the candidates when several match.
func (a *App) ldapResolve(ctx context.Context, k *ldapKind, q string, attrs []string) (*ldap.Entry, []*ldap.Entry, error) {
	q = strings.TrimSpace(q)
	if q == "" {
		return nil, nil, usagef("missing %s name or id", k.name)
	}
	e := ldap.EscapeFilter(q)
	var filter string
	fuzzy := false
	switch {
	case k == ldapUserKind && strings.EqualFold(q, "me"):
		f, err := a.meFilter(ctx)
		if err != nil {
			return nil, nil, err
		}
		filter = f
	case looksLikeDN(q):
		o, err := a.read(ctx, q, attrs)
		if err != nil {
			return nil, nil, err
		}
		return o, nil, nil
	case isGUID(q):
		b, _ := ldap.GUIDBytes(q)
		filter = "(objectGUID=" + ldap.EscapeBytes(b) + ")"
	case sidRe.MatchString(q):
		filter = "(objectSid=" + e + ")"
	case strings.Contains(q, `\`):
		filter = "(sAMAccountName=" + ldap.EscapeFilter(q[strings.LastIndexByte(q, '\\')+1:]) + ")"
	case strings.Contains(q, "@"):
		filter = "(|(userPrincipalName=" + e + ")(mail=" + e + ")(proxyAddresses=smtp:" + e + "))"
	default:
		fuzzy = true
		filter = "(|(sAMAccountName=" + e + ")(name=" + e + ")(displayName=" + e + ")"
		if k == ldapComputerKind {
			filter += "(sAMAccountName=" + e + "$)(dNSHostName=" + e + ")"
		}
		filter += ")"
	}
	es, _, err := a.search(ctx, and(k.class, filter), attrs, 11)
	if err != nil {
		return nil, nil, err
	}
	if len(es) == 0 && fuzzy {
		es, _, err = a.fuzzy(ctx, k.class, q, attrs, 11)
		if err != nil {
			return nil, nil, err
		}
	}
	switch len(es) {
	case 0:
		if fuzzy {
			return nil, nil, fmt.Errorf("no %s matches %q", k.name, q)
		}
		return nil, nil, fmt.Errorf("%s %q not found", k.name, q)
	case 1:
		return es[0], nil, nil
	}
	return nil, es, nil
}

// fuzzy searches with Active Directory's ambiguous name resolution (anr),
// which matches name prefixes and "first last" pairs, then falls back to
// substring matches.
func (a *App) fuzzy(ctx context.Context, base, q string, attrs []string, limit int) ([]*ldap.Entry, bool, error) {
	e := ldap.EscapeFilter(strings.TrimSpace(q))
	es, more, err := a.search(ctx, and(base, "(anr="+e+")"), attrs, limit)
	if err == nil && len(es) > 0 {
		return es, more, nil
	}
	if err != nil && ctx.Err() != nil {
		return nil, false, err
	}
	return a.search(ctx, and(base, "(|(displayName=*"+e+"*)(name=*"+e+"*)(sAMAccountName=*"+e+"*))"), attrs, limit)
}

// ldapResolveOne resolves q and reports ambiguity like the Graph commands.
func (a *App) ldapResolveOne(ctx context.Context, k *ldapKind, q string, attrs []string) (*ldap.Entry, error) {
	o, cands, err := a.ldapResolve(ctx, k, q, attrs)
	if err != nil {
		return nil, err
	}
	if o != nil {
		return o, nil
	}
	p := *a.Out
	p.W = a.Stderr
	p.Format = "table"
	fmt.Fprintf(a.Stderr, "%d %s match %q, be more specific or use a DN, login or UPN:\n", len(cands), k.plural, q)
	cols := append(append([]output.Col{}, k.table...), output.Col{Header: "DN", Field: "distinguishedName"})
	p.List(a.toObjects(cands), cols, nil) //nolint:errcheck
	return nil, fmt.Errorf("ambiguous %s %q", k.name, q)
}

func detailAttrs(k *ldapKind) []string {
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		if !seen[strings.ToLower(s)] {
			seen[strings.ToLower(s)] = true
			out = append(out, s)
		}
	}
	for _, f := range k.detail {
		p := f.Field
		if strings.HasPrefix(p, "_") {
			continue
		}
		if j := strings.IndexByte(p, '.'); j >= 0 {
			p = p[:j]
		}
		switch p {
		case "enabled":
			add("userAccountControl")
		case "lockedOut", "passwordExpired":
			add("msDS-User-Account-Control-Computed")
		default:
			add(p)
		}
	}
	for _, s := range []string{"objectClass", "managedBy", "manager", "memberOf", "groupType", "displayName", "name", "cn", "userAccountControl"} {
		add(s)
	}
	return out
}

func ldapShowCmd(k *ldapKind) func(context.Context, *App) error {
	return func(ctx context.Context, a *App) error {
		q := joinArgs(a.Opts.Args)
		if q == "" {
			return usagef("missing %s name or id", k.name)
		}
		hit, cands, err := a.ldapResolve(ctx, k, q, k.attrs)
		if err != nil {
			return err
		}
		if hit == nil {
			if a.Opts.Count {
				fmt.Fprintln(a.Stdout, len(cands))
				return nil
			}
			return a.Out.List(a.toObjects(cands), a.tableCols(k.table), ldapAttrs(a, k.fields))
		}
		attrs := ldapAttrs(a, detailAttrs(k))
		e, err := a.read(ctx, hit.DN, attrs)
		if err != nil {
			return err
		}
		o := ldapObject(e)
		if len(a.Opts.Select) > 0 {
			var fs []output.Field
			for _, f := range a.Opts.Select {
				fs = append(fs, output.Field{Label: f, Field: f})
			}
			return a.Out.Detail(o, fs)
		}
		a.ldapEnrich(ctx, k, e, o)
		return a.Out.Detail(o, k.detail)
	}
}

// ldapEnrich adds the manager, owners and member counts of the detail view.
func (a *App) ldapEnrich(ctx context.Context, k *ldapKind, e *ldap.Entry, o graph.Object) {
	if v := e.Get("memberOf"); len(v) > 0 {
		o["_groups"] = strconv.Itoa(len(v))
	}
	if m := e.First("manager"); m != "" {
		if me, err := a.read(ctx, m, []string{"displayName", "name", "sAMAccountName", "userPrincipalName", "mail", "title"}); err == nil {
			mo := me.Object()
			if mo["displayName"] == nil {
				mo["displayName"] = ldap.FirstRDNValue(m)
			}
			o["manager"] = mo
		} else {
			o["manager"] = map[string]any{"displayName": ldap.FirstRDNValue(m), "distinguishedName": m}
		}
	}
	var owners []string
	for _, dn := range append(e.Get("managedBy"), e.Get("msExchCoManagedByLink")...) {
		owners = append(owners, ldap.FirstRDNValue(dn))
	}
	if len(owners) > 0 {
		o["_owners"] = strings.Join(owners, ", ")
	}
	if k == ldapGroupKind {
		o["_type"] = o["_typeShort"]
		direct, nested := -1, -1
		if es, _, err := a.search(ctx, a.membersFilter(e, false), []string{"distinguishedName"}, 0); err == nil {
			direct = len(es)
		}
		if es, _, err := a.search(ctx, a.membersFilter(e, true), []string{"distinguishedName"}, 0); err == nil {
			nested = len(es)
		}
		if direct >= 0 {
			o["_members"] = strconv.Itoa(direct) + " direct"
			if nested >= 0 && nested != direct {
				o["_members"] = fmt.Sprintf("%d direct, %d including nested", direct, nested)
			}
		}
	}
}

func ldapListCmd(k *ldapKind) func(context.Context, *App) error {
	return func(ctx context.Context, a *App) error {
		uf, err := a.userFilter()
		if err != nil {
			return err
		}
		text := joinArgs(a.Opts.Args)
		attrs := ldapAttrs(a, k.attrs)
		limit := a.limit()
		if a.Opts.Count {
			limit, attrs = 0, []string{"distinguishedName"}
		}
		var es []*ldap.Entry
		var more bool
		if text != "" {
			es, more, err = a.fuzzy(ctx, and(k.class, uf), text, attrs, limit)
		} else {
			es, more, err = a.search(ctx, and(k.class, uf), attrs, limit)
		}
		if err != nil {
			return err
		}
		return a.printLDAPList(es, more, a.tableCols(k.table), ldapAttrs(a, k.fields))
	}
}

func (a *App) printLDAPList(es []*ldap.Entry, more bool, cols []output.Col, flds []string) error {
	if a.Opts.Count {
		fmt.Fprintln(a.Stdout, len(es))
		return nil
	}
	if err := a.Out.List(a.toObjects(es), cols, flds); err != nil {
		return err
	}
	a.moreHint(len(es), more)
	if len(es) == 0 {
		a.hint("no results")
	}
	return nil
}

// relationLDAP lists a mixed set of objects (members, groups, reports).
func (a *App) relationLDAP(ctx context.Context, filter string) error {
	uf, err := a.userFilter()
	if err != nil {
		return err
	}
	attrs := ldapAttrs(a, ldapMemberAttrs)
	limit := a.limit()
	if a.Opts.Count {
		limit, attrs = 0, []string{"distinguishedName"}
	}
	es, more, err := a.search(ctx, and(filter, uf), attrs, limit)
	if err != nil {
		return err
	}
	return a.printLDAPList(es, more, a.tableCols(ldapMemberCols), ldapAttrs(a, ldapMemberFields))
}

// rid returns the relative identifier (last component) of a binary SID.
func rid(sid []byte) string {
	s := ldap.SIDString(sid)
	if i := strings.LastIndexByte(s, '-'); i > 0 {
		return s[i+1:]
	}
	return ""
}

// membersFilter selects the members of group g. Members whose primary
// group is g (e.g. Domain Users) are not listed in "member" and are added
// through primaryGroupID.
func (a *App) membersFilter(g *ldap.Entry, transitive bool) string {
	dn := ldap.EscapeFilter(g.DN)
	f := "(memberOf=" + dn + ")"
	if transitive {
		f = "(memberOf:" + ldap.MatchingRuleInChain + ":=" + dn + ")"
	}
	if r := rid([]byte(g.First("objectSid"))); r != "" {
		f = "(|" + f + "(primaryGroupID=" + r + "))"
	}
	return f
}

func ldapMembersCmd(ctx context.Context, a *App) error {
	g, err := a.ldapResolveOne(ctx, ldapGroupKind, joinArgs(a.Opts.Args), []string{"name", "objectSid"})
	if err != nil {
		return err
	}
	return a.relationLDAP(ctx, a.membersFilter(g, a.Opts.Transitive))
}

func ldapMemberOfCmd(ctx context.Context, a *App) error {
	u, err := a.ldapResolveOne(ctx, ldapUserKind, joinArgs(a.Opts.Args), []string{"name", "objectSid", "primaryGroupID"})
	if err != nil {
		return err
	}
	dn := ldap.EscapeFilter(u.DN)
	f := "(member=" + dn + ")"
	if a.Opts.Transitive {
		f = "(member:" + ldap.MatchingRuleInChain + ":=" + dn + ")"
	}
	// Include the primary group (usually Domain Users), as Get-ADPrincipalGroupMembership does.
	if sid, pg := ldap.SIDString([]byte(u.First("objectSid"))), u.First("primaryGroupID"); sid != "" && pg != "" {
		f = "(|" + f + "(objectSid=" + sid[:strings.LastIndexByte(sid, '-')+1] + pg + "))"
	}
	return a.relationLDAP(ctx, and("(objectClass=group)", f))
}

func ldapReportsCmd(ctx context.Context, a *App) error {
	u, err := a.ldapResolveOne(ctx, ldapUserKind, joinArgs(a.Opts.Args), []string{"name"})
	if err != nil {
		return err
	}
	return a.relationLDAP(ctx, "(manager="+ldap.EscapeFilter(u.DN)+")")
}

var ldapPersonAttrs = []string{"displayName", "name", "sAMAccountName", "userPrincipalName", "title", "department", "mail", "manager"}

func ldapManagerCmd(ctx context.Context, a *App) error {
	u, err := a.ldapResolveOne(ctx, ldapUserKind, joinArgs(a.Opts.Args), ldapPersonAttrs)
	if err != nil {
		return err
	}
	if !a.Opts.Chain {
		m := u.First("manager")
		if m == "" {
			return fmt.Errorf("no manager set")
		}
		me, err := a.read(ctx, m, ldapPersonAttrs)
		if err != nil {
			return err
		}
		return a.Out.Detail(ldapObject(me), fields("displayName", "sAMAccountName", "userPrincipalName", "title", "department", "mail", "distinguishedName"))
	}
	var chain []graph.Object
	seen := map[string]bool{}
	for cur, level := u, 0; cur != nil && level < 50; level++ {
		o := ldapObject(cur)
		delete(o, "manager")
		o["_level"] = strconv.Itoa(level)
		chain = append(chain, o)
		seen[strings.ToLower(cur.DN)] = true
		next := cur.First("manager")
		if next == "" || seen[strings.ToLower(next)] {
			break
		}
		if cur, err = a.read(ctx, next, ldapPersonAttrs); err != nil {
			return err
		}
	}
	cols := []output.Col{{Header: "LEVEL", Field: "_level"}, {Header: "NAME", Field: "_name"}, {Header: "LOGIN", Field: "sAMAccountName"}, {Header: "TITLE", Field: "title"}, {Header: "DEPARTMENT", Field: "department"}}
	return a.Out.List(chain, cols, []string{"_level", "distinguishedName", "displayName", "sAMAccountName", "userPrincipalName", "title", "department"})
}

func ldapOwnersCmd(ctx context.Context, a *App) error {
	args := a.Opts.Args
	k := ldapGroupKind
	if len(args) > 1 {
		switch strings.ToLower(args[0]) {
		case "group":
			args = args[1:]
		case "device":
			k, args = ldapComputerKind, args[1:]
		case "app", "sp":
			return errors.New("app registrations and service principals exist only in Entra ID (use the Graph backend)")
		}
	}
	o, err := a.ldapResolveOne(ctx, k, joinArgs(args), []string{"name", "managedBy", "msExchCoManagedByLink"})
	if err != nil {
		return err
	}
	dns := append(o.Get("managedBy"), o.Get("msExchCoManagedByLink")...)
	if len(dns) == 0 {
		a.hint("no owner (managedBy) set")
	}
	var es []*ldap.Entry
	for _, dn := range dns {
		e, err := a.read(ctx, dn, ldapAttrs(a, ldapMemberAttrs))
		if err != nil {
			return err
		}
		es = append(es, e)
	}
	return a.printLDAPList(es, false, a.tableCols(ldapMemberCols), ldapAttrs(a, ldapMemberFields))
}

func ldapFindCmd(ctx context.Context, a *App) error {
	q := joinArgs(a.Opts.Args)
	if q == "" {
		return usagef("missing search text")
	}
	n := a.Opts.Top
	if n == 0 {
		n = 25
	}
	es, more, err := a.fuzzy(ctx, "(|(objectCategory=person)(objectClass=group)(objectClass=computer))", q, ldapMemberAttrs, n)
	if err != nil {
		return err
	}
	rows := a.toObjects(es)
	for _, r := range rows {
		r["_kind"] = r["_type"]
		if a.Out.Format == "json" {
			r["entractlType"] = r["objectType"]
		}
	}
	cols := []output.Col{{Header: "TYPE", Field: "_kind"}, {Header: "NAME", Field: "_name"}, {Header: "LOGIN", Field: "sAMAccountName"}, {Header: "UPN / MAIL / HOST", Field: "_ident"}}
	if err := a.Out.List(rows, cols, []string{"objectType", "distinguishedName", "name", "sAMAccountName", "userPrincipalName", "mail"}); err != nil {
		return err
	}
	a.moreHint(len(rows), more)
	if len(rows) == 0 {
		a.hint("no results")
	}
	return nil
}

// ldapRawCmd runs any LDAP search: entractl ldap '<filter>' [-s attrs] [-q base=DN] [-q scope=one].
func ldapRawCmd(ctx context.Context, a *App) error {
	filter := joinArgs(a.Opts.Args)
	if filter == "" {
		return usagef("missing LDAP filter, e.g. '(&(objectClass=user)(department=Finance))'")
	}
	f, err := ldap.ParseFilter(filter)
	if err != nil {
		return usagef("%v", err)
	}
	if uf, err := a.userFilter(); err != nil {
		return err
	} else if uf != "" {
		filter = and(f.String(), uf)
	} else {
		filter = f.String()
	}
	d, err := a.directory(ctx)
	if err != nil {
		return err
	}
	req := &ldap.SearchRequest{Base: a.ldapBase, Scope: ldap.ScopeSubtree, Filter: filter, Attrs: a.Opts.Select, Limit: a.limit()}
	for _, kv := range a.Opts.Query {
		k, v, _ := strings.Cut(kv, "=")
		switch strings.ToLower(k) {
		case "base":
			req.Base = v
		case "scope":
			if req.Scope, err = ldap.ParseScope(v); err != nil {
				return usagef("%v", err)
			}
		default:
			return usagef("unknown query parameter %q (base, scope)", k)
		}
	}
	if a.Opts.Count {
		req.Attrs, req.Limit = []string{"distinguishedName"}, 0
	}
	es, more, err := d.Search(ctx, req)
	if err != nil {
		return err
	}
	if a.Opts.Count {
		fmt.Fprintln(a.Stdout, len(es))
		return nil
	}
	rows := make([]graph.Object, len(es))
	for i, e := range es {
		rows[i] = e.Object()
	}
	format := a.Opts.Output
	if format == "" {
		format = "json"
	}
	p := *a.Out
	p.Format = format
	if format == "json" {
		if err := p.JSON(rows); err != nil {
			return err
		}
	} else {
		var cols []output.Col
		var flds []string
		if len(a.Opts.Select) > 0 {
			cols, flds = a.tableCols(nil), a.Opts.Select
		} else {
			cols = output.AutoCols(rows, 6)
			for _, c := range cols {
				flds = append(flds, c.Field)
			}
		}
		if err := p.List(rows, cols, flds); err != nil {
			return err
		}
	}
	a.moreHint(len(rows), more)
	return nil
}

// ldapWhoami describes the LDAP connection and the signed-in account.
func (a *App) ldapWhoami(ctx context.Context) (graph.Object, error) {
	if _, err := a.directory(ctx); err != nil {
		return nil, err
	}
	info := graph.Object{
		"backend": "ldap (on-premises Active Directory)",
		"account": a.ldapInfo.User,
		"auth":    a.ldapInfo.Auth,
		"server":  a.ldapInfo.Server,
		"baseDN":  a.ldapBase,
		"domain":  ldap.DomainFromDN(a.ldapBase),
	}
	if f, err := a.meFilter(ctx); err == nil {
		if es, _, err := a.search(ctx, and(ldapUserKind.class, f), []string{"displayName", "sAMAccountName", "userPrincipalName", "title", "mail"}, 1); err == nil && len(es) == 1 {
			o := es[0].Object()
			for _, k := range []string{"displayName", "sAMAccountName", "userPrincipalName", "title", "mail", "distinguishedName"} {
				if v, ok := o[k]; ok {
					info[k] = v
				}
			}
		}
	}
	return info, nil
}

var whoamiLDAPFields = fields("displayName|name", "sAMAccountName", "userPrincipalName", "title", "mail",
	"account", "domain", "server", "baseDN|base DN", "auth", "backend")

func ldapWhoamiCmd(ctx context.Context, a *App) error {
	info, err := a.ldapWhoami(ctx)
	if err != nil {
		return err
	}
	return a.Out.Detail(info, whoamiLDAPFields)
}

// ldapLoginCmd checks the LDAP connection and makes LDAP the default backend.
func ldapLoginCmd(ctx context.Context, a *App) error {
	info, err := a.ldapWhoami(ctx)
	if err != nil {
		return fmt.Errorf("cannot connect to Active Directory: %w", err)
	}
	if fc, ferr := config.LoadFile(); ferr == nil {
		changed := fc.Backend != "ldap"
		fc.Backend = "ldap"
		if a.Opts.User != "" && a.ldapAuthMode() == "simple" && fc.LDAPUser != a.Opts.User {
			fc.LDAPUser, changed = a.Opts.User, true
		}
		if changed {
			if err := fc.Save(); err != nil {
				return err
			}
		}
	}
	who := str(info, "account")
	if n := str(info, "displayName"); n != "" {
		who = n + " (" + who + ")"
	}
	fmt.Fprintf(a.Stderr, "Connected to Active Directory %s through %s as %s.\nAuthentication: %s.\nThe LDAP backend is now the default (entractl config set backend graph to go back to Entra ID).\n",
		str(info, "domain"), str(info, "server"), who, str(info, "auth"))
	return nil
}

// ldapUnavailable explains why a Graph-only command has no LDAP version.
var ldapUnavailable = map[string]string{
	"sp":    "service principals (enterprise applications) exist only in Entra ID",
	"sps":   "service principals (enterprise applications) exist only in Entra ID",
	"app":   "app registrations exist only in Entra ID",
	"apps":  "app registrations exist only in Entra ID",
	"roles": "Entra directory roles do not exist in Active Directory; for privileged AD groups try: entractl groups -f '(adminCount=1)'",
	"get":   "it calls Microsoft Graph; for a raw LDAP search use: entractl ldap '<filter>'",
}
