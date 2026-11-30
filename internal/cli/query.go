package cli

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/boisvertmathieu/entractl/internal/graph"
	"github.com/boisvertmathieu/entractl/internal/output"
)

var guidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func isGUID(s string) bool { return guidRe.MatchString(s) }

func odataQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// searchExpr builds a $search expression matching q on several properties.
func searchExpr(props []string, q string) string {
	q = strings.TrimSpace(strings.NewReplacer(`"`, "", `\`, "").Replace(q))
	parts := make([]string, len(props))
	for i, p := range props {
		parts[i] = fmt.Sprintf(`"%s:%s"`, p, q)
	}
	return strings.Join(parts, " OR ")
}

// startsWithExpr builds a $filter fallback for tenants/types without $search.
func startsWithExpr(props []string, q string) string {
	parts := make([]string, len(props))
	for i, p := range props {
		parts[i] = fmt.Sprintf("startswith(%s,%s)", p, odataQuote(q))
	}
	return strings.Join(parts, " or ")
}

func andFilter(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	return "(" + a + ") and (" + b + ")"
}

func joinArgs(args []string) string { return strings.TrimSpace(strings.Join(args, " ")) }

// listSelect returns the properties to request for a list.
func (a *App) listSelect(k *Kind) []string {
	if len(a.Opts.Select) > 0 {
		return a.Opts.Select
	}
	return k.Select
}

// tableCols returns columns for table output.
func (a *App) tableCols(def []output.Col) []output.Col {
	if len(a.Opts.Select) == 0 {
		return def
	}
	cols := make([]output.Col, len(a.Opts.Select))
	for i, f := range a.Opts.Select {
		cols[i] = output.Col{Header: strings.ToUpper(f), Field: f}
	}
	return cols
}

// queryParams builds OData parameters for a collection request.
func (a *App) queryParams(sel []string, search, filter string, noTop bool) (url.Values, bool) {
	q := url.Values{}
	if len(sel) > 0 {
		q.Set("$select", strings.Join(sel, ","))
	}
	if !noTop {
		q.Set("$top", strconv.Itoa(a.pageSize()))
	}
	eventual := false
	if search != "" {
		q.Set("$search", search)
		eventual = true
	}
	if filter != "" {
		q.Set("$filter", filter)
		eventual = true // enables advanced query capabilities (ne, endsWith, not...)
	}
	if a.Opts.OrderBy != "" {
		q.Set("$orderby", a.Opts.OrderBy)
		eventual = true
	}
	if eventual {
		q.Set("$count", "true")
	}
	return q, eventual
}

// collection fetches path with an optional free-text term. It falls back to
// startswith() filters when $search is rejected.
func (a *App) collection(ctx context.Context, k *Kind, path, text string, sel []string) ([]graph.Object, bool, error) {
	if a.Opts.Count {
		return nil, false, a.count(ctx, k, path, text)
	}
	search := ""
	if text != "" && len(k.SearchProps) > 0 {
		search = searchExpr(k.SearchProps, text)
	}
	filter := a.Opts.Filter
	if text != "" && search == "" {
		filter = andFilter(filter, startsWithExpr(k.FilterProps, text))
	}
	q, eventual := a.queryParams(sel, search, filter, k.NoTop)
	items, more, err := a.Graph.List(ctx, path, q, eventual, a.limit())
	if err != nil && search != "" && graph.IsBadRequest(err) && len(k.FilterProps) > 0 {
		filter = andFilter(a.Opts.Filter, startsWithExpr(k.FilterProps, text))
		q, eventual = a.queryParams(sel, "", filter, k.NoTop)
		items, more, err = a.Graph.List(ctx, path, q, eventual, a.limit())
	}
	if err != nil {
		return nil, false, err
	}
	compute(k, items)
	return items, more, nil
}

func (a *App) count(ctx context.Context, k *Kind, path, text string) error {
	q := url.Values{}
	if text != "" && len(k.SearchProps) > 0 {
		q.Set("$search", searchExpr(k.SearchProps, text))
	} else if text != "" {
		q.Set("$filter", startsWithExpr(k.FilterProps, text))
	}
	if a.Opts.Filter != "" {
		q.Set("$filter", andFilter(q.Get("$filter"), a.Opts.Filter))
	}
	n, err := a.Graph.Count(ctx, path, q)
	if err != nil {
		return err
	}
	fmt.Fprintln(a.Stdout, n)
	return nil
}

func compute(k *Kind, items []graph.Object) {
	for _, it := range items {
		if k != nil && k.Compute != nil {
			k.Compute(it)
		} else if k == nil {
			computeMember(it)
		}
	}
}

// resolve finds exactly one object of kind k matching q. If several match, it
// returns them as candidates and a nil object.
func (a *App) resolve(ctx context.Context, k *Kind, q string, sel []string) (graph.Object, []graph.Object, error) {
	q = strings.TrimSpace(q)
	if q == "" {
		return nil, nil, usagef("missing %s name or id", k.Name)
	}
	params := url.Values{}
	if len(sel) > 0 {
		params.Set("$select", strings.Join(sel, ","))
	}
	get := func(path string) (graph.Object, error) { return a.Graph.Get(ctx, path, params, false) }

	if k == userKind && strings.EqualFold(q, "me") {
		o, err := get("/me")
		return o, nil, err
	}
	if isGUID(q) || (k == userKind && strings.Contains(q, "@")) {
		o, err := get(k.Path + "/" + url.PathEscape(q))
		if err == nil {
			return o, nil, nil
		}
		if !graph.IsNotFound(err) {
			return nil, nil, err
		}
		// Not an object id: try alternate keys.
		var filter string
		switch {
		case k == userKind:
			filter = fmt.Sprintf("mail eq %s or otherMails/any(m:m eq %s) or proxyAddresses/any(p:p eq %s)",
				odataQuote(q), odataQuote(q), odataQuote("smtp:"+q))
		case (k == spKind || k == appKind) && isGUID(q):
			filter = "appId eq " + odataQuote(q)
		case k == deviceKind && isGUID(q):
			filter = "deviceId eq " + odataQuote(q)
		default:
			return nil, nil, fmt.Errorf("%s %q not found", k.Name, q)
		}
		return a.pickOne(ctx, k, q, filter, sel)
	}
	if k == groupKind && strings.Contains(q, "@") {
		return a.pickOne(ctx, k, q, "mail eq "+odataQuote(q)+" or proxyAddresses/any(p:p eq "+odataQuote("smtp:"+q)+")", sel)
	}
	// Exact display name first, then free-text search.
	pq := url.Values{"$filter": {"displayName eq " + odataQuote(q)}, "$top": {"10"}, "$count": {"true"}}
	if len(sel) > 0 {
		pq.Set("$select", strings.Join(sel, ","))
	}
	items, _, err := a.Graph.List(ctx, k.Path, pq, true, 10)
	if err != nil {
		return nil, nil, err
	}
	if len(items) == 1 {
		return items[0], nil, nil
	}
	if len(items) > 1 {
		compute(k, items)
		return nil, items, nil
	}
	savedFilter, savedCount := a.Opts.Filter, a.Opts.Count
	a.Opts.Filter, a.Opts.Count = "", false
	items, _, err = a.collection(ctx, k, k.Path, q, k.Select)
	a.Opts.Filter, a.Opts.Count = savedFilter, savedCount
	if err != nil {
		return nil, nil, err
	}
	switch len(items) {
	case 0:
		return nil, nil, fmt.Errorf("no %s matches %q", k.Name, q)
	case 1:
		if len(sel) > 0 && !sameFields(sel, k.Select) {
			o, err := get(k.Path + "/" + url.PathEscape(str(items[0], "id")))
			return o, nil, err
		}
		return items[0], nil, nil
	}
	return nil, items, nil
}

func (a *App) pickOne(ctx context.Context, k *Kind, q, filter string, sel []string) (graph.Object, []graph.Object, error) {
	pq := url.Values{"$filter": {filter}, "$top": {"10"}, "$count": {"true"}}
	if len(sel) > 0 {
		pq.Set("$select", strings.Join(sel, ","))
	}
	items, _, err := a.Graph.List(ctx, k.Path, pq, true, 10)
	if err != nil {
		return nil, nil, err
	}
	switch len(items) {
	case 0:
		return nil, nil, fmt.Errorf("%s %q not found", k.Name, q)
	case 1:
		return items[0], nil, nil
	}
	compute(k, items)
	return nil, items, nil
}

func sameFields(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func str(o graph.Object, key string) string {
	s, _ := o[key].(string)
	return s
}

// resolveID resolves q to an object; on ambiguity it prints the candidates.
func (a *App) resolveID(ctx context.Context, k *Kind, q string) (graph.Object, error) {
	o, cands, err := a.resolve(ctx, k, q, []string{"id", "displayName"})
	if err != nil {
		return nil, err
	}
	if o != nil {
		return o, nil
	}
	return nil, a.ambiguous(k, q, cands)
}

func (a *App) ambiguous(k *Kind, q string, cands []graph.Object) error {
	p := *a.Out
	p.W = a.Stderr
	p.Format = "table"
	fmt.Fprintf(a.Stderr, "%d %s match %q, be more specific or use an id:\n", len(cands), k.Plural, q)
	cols := append([]output.Col{}, k.Table...)
	cols = append(cols, output.Col{Header: "ID", Field: "id"})
	p.List(cands, cols, nil) //nolint:errcheck
	return fmt.Errorf("ambiguous %s %q", k.Name, q)
}

// showCmd shows one object, or a list when the query matches several.
func showCmd(k *Kind) func(context.Context, *App) error {
	return func(ctx context.Context, a *App) error {
		q := joinArgs(a.Opts.Args)
		if q == "" {
			return usagef("missing %s name or id", k.Name)
		}
		sel := a.Opts.Select
		if len(sel) == 0 {
			sel = detailSelect(k)
		}
		var o graph.Object
		var cands []graph.Object
		var err error
		if k.Expand != "" && len(a.Opts.Select) == 0 && (isGUID(q) || strings.Contains(q, "@") || strings.EqualFold(q, "me")) {
			// Direct lookup with $expand in a single round trip.
			path := k.Path + "/" + url.PathEscape(q)
			if strings.EqualFold(q, "me") {
				path = "/me"
			}
			o, err = a.Graph.Get(ctx, path, url.Values{"$select": {strings.Join(sel, ",")}, "$expand": {k.Expand}}, false)
			if graph.IsNotFound(err) {
				o, cands, err = a.resolve(ctx, k, q, sel)
			}
		} else {
			o, cands, err = a.resolve(ctx, k, q, sel)
		}
		if err != nil {
			return err
		}
		if o == nil {
			if a.Opts.Count {
				fmt.Fprintln(a.Stdout, len(cands))
				return nil
			}
			return a.Out.List(cands, a.tableCols(k.Table), a.listSelect(k))
		}
		if k.Expand != "" && len(a.Opts.Select) == 0 && o["manager"] == nil {
			if m, err := a.Graph.Get(ctx, k.Path+"/"+url.PathEscape(str(o, "id"))+"/manager",
				url.Values{"$select": {"id,displayName,userPrincipalName"}}, false); err == nil {
				o["manager"] = m
			}
		}
		if len(a.Opts.Select) == 0 {
			a.enrich(ctx, k, o)
		}
		if k.Compute != nil {
			k.Compute(o)
		}
		var fields []output.Field
		if len(a.Opts.Select) > 0 {
			for _, f := range a.Opts.Select {
				fields = append(fields, output.Field{Label: f, Field: f})
			}
		} else {
			fields = k.Detail
		}
		return a.Out.Detail(o, fields)
	}
}

// enrich adds member/owner counts in parallel for the detail view.
func (a *App) enrich(ctx context.Context, k *Kind, o graph.Object) {
	id := url.PathEscape(str(o, "id"))
	var wg sync.WaitGroup
	var mu sync.Mutex
	set := func(key string, v any) { mu.Lock(); o[key] = v; mu.Unlock() }
	countInto := func(key, path string) {
		defer wg.Done()
		if n, err := a.Graph.Count(ctx, path, nil); err == nil {
			set(key, strconv.FormatInt(n, 10))
		}
	}
	namesInto := func(key, path string) {
		defer wg.Done()
		items, more, err := a.Graph.List(ctx, path, url.Values{"$select": {"id,displayName,userPrincipalName"}, "$top": {"10"}}, false, 10)
		if err != nil {
			return
		}
		var names []string
		for _, it := range items {
			n := str(it, "userPrincipalName")
			if n == "" {
				n = str(it, "displayName")
			}
			names = append(names, n)
		}
		s := strings.Join(names, ", ")
		if more {
			s += ", ..."
		}
		set(key, s)
	}
	switch k {
	case groupKind:
		wg.Add(3)
		go countInto("_direct", k.Path+"/"+id+"/members")
		go countInto("_nested", k.Path+"/"+id+"/transitiveMembers")
		go namesInto("_owners", k.Path+"/"+id+"/owners")
		wg.Wait()
		if d, ok := o["_direct"].(string); ok {
			o["_members"] = d + " direct"
			if n, ok := o["_nested"].(string); ok && n != d {
				o["_members"] = d + " direct, " + n + " including nested"
			}
		}
		delete(o, "_direct")
		delete(o, "_nested")
	case spKind, appKind:
		wg.Add(1)
		go namesInto("_owners", k.Path+"/"+id+"/owners")
		wg.Wait()
	}
}

// listCmd lists or searches a collection.
func listCmd(k *Kind) func(context.Context, *App) error {
	return func(ctx context.Context, a *App) error {
		items, more, err := a.collection(ctx, k, k.Path, joinArgs(a.Opts.Args), a.listSelect(k))
		if err != nil || a.Opts.Count {
			return err
		}
		if err := a.Out.List(items, a.tableCols(k.Table), a.listSelect(k)); err != nil {
			return err
		}
		a.moreHint(len(items), more)
		if len(items) == 0 {
			a.hint("no results")
		}
		return nil
	}
}

// relation lists a mixed directoryObject collection such as members.
func (a *App) relation(ctx context.Context, path string) error {
	sel := memberSelect
	if len(a.Opts.Select) > 0 {
		sel = a.Opts.Select
	}
	if a.Opts.Count {
		q := url.Values{}
		if a.Opts.Filter != "" {
			q.Set("$filter", a.Opts.Filter)
		}
		n, err := a.Graph.Count(ctx, path, q)
		if err != nil {
			return err
		}
		fmt.Fprintln(a.Stdout, n)
		return nil
	}
	q, eventual := a.queryParams(sel, "", a.Opts.Filter, false)
	items, more, err := a.Graph.List(ctx, path, q, eventual, a.limit())
	if err != nil {
		return err
	}
	compute(nil, items)
	fields := sel
	if len(a.Opts.Select) == 0 {
		fields = []string{"id", "@odata.type", "displayName", "userPrincipalName", "mail", "jobTitle", "appId"}
	}
	if err := a.Out.List(items, a.tableCols(memberCols), fields); err != nil {
		return err
	}
	a.moreHint(len(items), more)
	if len(items) == 0 {
		a.hint("no results")
	}
	return nil
}

func membersCmd(ctx context.Context, a *App) error {
	g, err := a.resolveID(ctx, groupKind, joinArgs(a.Opts.Args))
	if err != nil {
		return err
	}
	rel := "/members"
	if a.Opts.Transitive {
		rel = "/transitiveMembers"
	}
	return a.relation(ctx, groupKind.Path+"/"+url.PathEscape(str(g, "id"))+rel)
}

func userPath(ctx context.Context, a *App, q string) (string, error) {
	if q == "" {
		return "", usagef("missing user (name, upn, id or 'me')")
	}
	if strings.EqualFold(q, "me") {
		return "/me", nil
	}
	if isGUID(q) || strings.Contains(q, "@") {
		// Graph accepts the UPN as key; avoid a lookup round trip.
		return "/users/" + url.PathEscape(q), nil
	}
	u, err := a.resolveID(ctx, userKind, q)
	if err != nil {
		return "", err
	}
	return "/users/" + url.PathEscape(str(u, "id")), nil
}

func memberOfCmd(ctx context.Context, a *App) error {
	p, err := userPath(ctx, a, joinArgs(a.Opts.Args))
	if err != nil {
		return err
	}
	rel := "/memberOf"
	if a.Opts.Transitive {
		rel = "/transitiveMemberOf"
	}
	return a.relation(ctx, p+rel)
}

func reportsCmd(ctx context.Context, a *App) error {
	p, err := userPath(ctx, a, joinArgs(a.Opts.Args))
	if err != nil {
		return err
	}
	return a.relation(ctx, p+"/directReports")
}

func ownersCmd(ctx context.Context, a *App) error {
	args := a.Opts.Args
	k := groupKind
	if len(args) > 1 {
		if kk, ok := map[string]*Kind{"group": groupKind, "app": appKind, "sp": spKind, "device": deviceKind}[strings.ToLower(args[0])]; ok {
			k, args = kk, args[1:]
		}
	}
	o, err := a.resolveID(ctx, k, joinArgs(args))
	if err != nil {
		return err
	}
	rel := "/owners"
	if k == deviceKind {
		rel = "/registeredOwners"
	}
	return a.relation(ctx, k.Path+"/"+url.PathEscape(str(o, "id"))+rel)
}

func managerCmd(ctx context.Context, a *App) error {
	p, err := userPath(ctx, a, joinArgs(a.Opts.Args))
	if err != nil {
		return err
	}
	sel := "id,displayName,userPrincipalName,jobTitle,department,mail"
	if !a.Opts.Chain {
		m, err := a.Graph.Get(ctx, p+"/manager", url.Values{"$select": {sel}}, false)
		if graph.IsNotFound(err) {
			return fmt.Errorf("no manager set")
		}
		if err != nil {
			return err
		}
		return a.Out.Detail(m, fields("displayName", "userPrincipalName", "jobTitle", "department", "mail", "id"))
	}
	o, err := a.Graph.Get(ctx, p, url.Values{
		"$select": {sel},
		"$expand": {"manager($levels=max;$select=" + sel + ")"},
		"$count":  {"true"},
	}, true)
	if err != nil {
		return err
	}
	var chain []graph.Object
	level := 0
	for cur := o; cur != nil; level++ {
		cur["_level"] = strconv.Itoa(level)
		chain = append(chain, cur)
		next, _ := cur["manager"].(map[string]any)
		delete(cur, "manager")
		cur = next
	}
	cols := []output.Col{{Header: "LEVEL", Field: "_level"}, {Header: "NAME", Field: "displayName"}, {Header: "UPN", Field: "userPrincipalName"}, {Header: "TITLE", Field: "jobTitle"}, {Header: "DEPARTMENT", Field: "department"}}
	return a.Out.List(chain, cols, []string{"_level", "id", "displayName", "userPrincipalName", "jobTitle", "department"})
}

func rolesCmd(ctx context.Context, a *App) error {
	q := joinArgs(a.Opts.Args)
	roles, _, err := a.Graph.List(ctx, roleKind.Path, url.Values{"$select": {strings.Join(roleKind.Select, ",")}}, false, 0)
	if err != nil {
		return err
	}
	if q == "" {
		return a.Out.List(roles, a.tableCols(roleKind.Table), a.listSelect(roleKind))
	}
	var match []graph.Object
	for _, r := range roles {
		name := str(r, "displayName")
		if strings.EqualFold(name, q) || str(r, "id") == q || str(r, "roleTemplateId") == q {
			match = []graph.Object{r}
			break
		}
		if strings.Contains(strings.ToLower(name), strings.ToLower(q)) {
			match = append(match, r)
		}
	}
	switch len(match) {
	case 0:
		return fmt.Errorf("no active directory role matches %q (roles without members are not listed)", q)
	case 1:
		return a.relation(ctx, roleKind.Path+"/"+url.PathEscape(str(match[0], "id"))+"/members")
	}
	return a.ambiguous(roleKind, q, match)
}

// findCmd searches several object types in one $batch round trip.
func findCmd(ctx context.Context, a *App) error {
	q := joinArgs(a.Opts.Args)
	if q == "" {
		return usagef("missing search text")
	}
	n := a.Opts.Top
	if n == 0 {
		n = 10
	}
	if n > 999 {
		n = 999
	}
	type target struct {
		label string
		k     *Kind
		ident string
	}
	targets := []target{
		{"user", userKind, "userPrincipalName"},
		{"group", groupKind, "mail"},
		{"service principal", spKind, "appId"},
		{"app registration", appKind, "appId"},
		{"device", deviceKind, "operatingSystem"},
	}
	reqs := make([]graph.BatchRequest, len(targets))
	for i, t := range targets {
		qp := url.Values{
			"$select": {strings.Join(t.k.Select, ",")},
			"$search": {searchExpr(t.k.SearchProps, q)},
			"$top":    {strconv.Itoa(n)},
			"$count":  {"true"},
		}
		reqs[i] = graph.BatchRequest{ID: strconv.Itoa(i + 1), Path: t.k.Path + "?" + strings.ReplaceAll(qp.Encode(), "%24", "$"), Eventual: true}
	}
	resps, err := a.Graph.Batch(ctx, reqs)
	if err != nil {
		return err
	}
	var rows []graph.Object
	for i, r := range resps {
		t := targets[i]
		if r.Err != nil {
			fmt.Fprintf(a.Stderr, "warning: %s search failed: %v\n", t.label, r.Err)
			continue
		}
		compute(t.k, r.Items)
		for _, it := range r.Items {
			it["_kind"] = t.label
			it["_ident"] = it[t.ident]
			if t.k == groupKind {
				it["_kind"] = "group: " + str(it, "_type")
			}
			rows = append(rows, it)
		}
	}
	cols := []output.Col{{Header: "TYPE", Field: "_kind"}, {Header: "NAME", Field: "displayName"}, {Header: "UPN / MAIL / APP ID", Field: "_ident"}, {Header: "ID", Field: "id"}}
	if a.Out.Format == "json" {
		for _, r := range rows {
			r["entractlType"] = r["_kind"]
		}
	}
	if err := a.Out.List(rows, cols, []string{"_kind", "id", "displayName", "_ident"}); err != nil {
		return err
	}
	if len(rows) == 0 {
		a.hint("no results")
	}
	return nil
}

// getCmd performs a raw GET on any Graph path.
func getCmd(ctx context.Context, a *App) error {
	if len(a.Opts.Args) != 1 {
		return usagef("expected exactly one Graph path, e.g. /me or /users?$top=5")
	}
	path := a.Opts.Args[0]
	q := url.Values{}
	for _, kv := range a.Opts.Query {
		i := strings.IndexByte(kv, '=')
		q.Add(kv[:i], kv[i+1:])
	}
	if len(a.Opts.Select) > 0 {
		q.Set("$select", strings.Join(a.Opts.Select, ","))
	}
	eventual := strings.Contains(path, "$search") || strings.Contains(path, "$count") || q.Get("$search") != "" || q.Get("$count") != ""
	if a.Opts.Filter != "" {
		q.Set("$filter", a.Opts.Filter)
		q.Set("$count", "true")
		eventual = true
	}
	if a.Opts.OrderBy != "" {
		q.Set("$orderby", a.Opts.OrderBy)
	}
	if a.Opts.Top > 0 && q.Get("$top") == "" && !strings.Contains(path, "$top") {
		q.Set("$top", strconv.Itoa(a.pageSize()))
	}
	format := a.Opts.Output
	if format == "" {
		format = "json"
	}
	raw, err := a.Graph.GetRaw(ctx, path, q, eventual)
	if err != nil {
		return err
	}
	obj, isObj := raw.(map[string]any)
	if !isObj {
		if s, ok := raw.(string); ok {
			fmt.Fprintln(a.Stdout, s)
			return nil
		}
		return a.Out.JSON(raw)
	}
	vals, isList := obj["value"].([]any)
	if !isList {
		if format == "json" {
			return a.Out.JSON(obj)
		}
		p := *a.Out
		p.Format = format
		return p.Detail(obj, nil)
	}
	items := make([]graph.Object, 0, len(vals))
	for _, v := range vals {
		if m, ok := v.(map[string]any); ok {
			items = append(items, m)
		}
	}
	next, _ := obj["@odata.nextLink"].(string)
	limit := a.limit()
	if !a.Opts.All && a.Opts.Top == 0 {
		limit = len(items) // one page unless -a or -n
	}
	if next != "" && (limit == 0 || len(items) < limit) {
		remaining := 0
		if limit > 0 {
			remaining = limit - len(items)
		}
		more, hasMore, err := a.Graph.List(ctx, next, nil, eventual, remaining)
		if err != nil {
			return err
		}
		items = append(items, more...)
		if !hasMore {
			next = ""
		}
	} else if limit > 0 && len(items) > limit {
		items = items[:limit]
	}
	if format == "json" {
		if err := a.Out.JSON(items); err != nil {
			return err
		}
	} else {
		p := *a.Out
		p.Format = format
		var cols []output.Col
		var flds []string
		if len(a.Opts.Select) > 0 {
			cols = a.tableCols(nil)
			flds = a.Opts.Select
		} else {
			cols = output.AutoCols(items, 6)
			for _, c := range cols {
				flds = append(flds, c.Field)
			}
		}
		if err := p.List(items, cols, flds); err != nil {
			return err
		}
	}
	a.moreHint(len(items), next != "")
	return nil
}
