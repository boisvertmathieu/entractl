package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeGraph is a tiny in-memory imitation of the Graph endpoints we use.
type fakeGraph struct {
	t                *testing.T
	mu               sync.Mutex
	requests         []*http.Request
	rejectSearch     bool
	unauthorizedOnce bool
}

var (
	ada   = map[string]any{"id": "11111111-1111-1111-1111-111111111111", "displayName": "Ada Lovelace", "userPrincipalName": "ada@example.com", "mail": "ada@example.com", "jobTitle": "Engineer", "department": "R&D", "accountEnabled": true}
	alan  = map[string]any{"id": "22222222-2222-2222-2222-222222222222", "displayName": "Alan Turing", "userPrincipalName": "alan@example.com", "jobTitle": "Director", "accountEnabled": true}
	grace = map[string]any{"id": "33333333-3333-3333-3333-333333333333", "displayName": "Grace Hopper", "userPrincipalName": "grace@example.com", "jobTitle": "CTO"}
	eng   = map[string]any{"id": "44444444-4444-4444-4444-444444444444", "displayName": "Engineering", "mail": "eng@example.com", "groupTypes": []any{"Unified"}, "securityEnabled": false, "mailEnabled": true}
)

func withType(o map[string]any, t string) map[string]any {
	c := map[string]any{"@odata.type": "#microsoft.graph." + t}
	for k, v := range o {
		c[k] = v
	}
	return c
}

func (f *fakeGraph) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests = append(f.requests, r)
	unauth := f.unauthorizedOnce
	f.unauthorizedOnce = false
	f.mu.Unlock()
	if unauth {
		w.WriteHeader(401)
		io.WriteString(w, `{"error":{"code":"InvalidAuthenticationToken","message":"expired"}}`)
		return
	}
	if r.Header.Get("Authorization") != "Bearer test-token" {
		w.WriteHeader(401)
		return
	}
	q := r.URL.Query()
	path := strings.TrimPrefix(r.URL.Path, "/v1.0")
	needEventual := q.Get("$search") != "" || strings.HasSuffix(path, "/$count")
	if needEventual && r.Header.Get("ConsistencyLevel") != "eventual" {
		w.WriteHeader(400)
		io.WriteString(w, `{"error":{"code":"Request_UnsupportedQuery","message":"needs ConsistencyLevel"}}`)
		return
	}
	list := func(items ...map[string]any) {
		json.NewEncoder(w).Encode(map[string]any{"value": items})
	}
	switch {
	case path == "/users/ada@example.com" || path == "/users/"+ada["id"].(string) || path == "/me":
		o := map[string]any{}
		for k, v := range ada {
			o[k] = v
		}
		if strings.Contains(q.Get("$expand"), "manager") {
			o["manager"] = map[string]any{"id": alan["id"], "displayName": "Alan Turing", "userPrincipalName": "alan@example.com"}
		}
		json.NewEncoder(w).Encode(o)
	case path == "/users/nobody@example.com":
		w.WriteHeader(404)
		io.WriteString(w, `{"error":{"code":"Request_ResourceNotFound","message":"not found"}}`)
	case path == "/users" && q.Get("$search") != "":
		if f.rejectSearch {
			w.WriteHeader(400)
			io.WriteString(w, `{"error":{"code":"Request_UnsupportedQuery","message":"search not supported"}}`)
			return
		}
		if strings.Contains(q.Get("$search"), "a") {
			list(ada, alan)
		} else {
			list()
		}
	case path == "/users" && strings.HasPrefix(q.Get("$filter"), "startswith("):
		list(ada)
	case path == "/users" && strings.Contains(q.Get("$filter"), "mail eq"):
		list()
	case path == "/users" && strings.Contains(q.Get("$filter"), "displayName eq 'Ada Lovelace'"):
		list(ada)
	case path == "/users" && strings.Contains(q.Get("$filter"), "displayName eq"):
		list()
	case path == "/users" && q.Get("$skiptoken") == "":
		json.NewEncoder(w).Encode(map[string]any{"value": []any{ada, alan}, "@odata.nextLink": "http://" + r.Host + "/v1.0/users?$skiptoken=2"})
	case path == "/users" && q.Get("$skiptoken") == "2":
		list(grace)
	case path == "/users/$count":
		io.WriteString(w, "\ufeff42")
	case path == "/groups" && strings.Contains(q.Get("$filter"), "displayName eq 'Engineering'"):
		list(eng)
	case path == "/groups" && strings.Contains(q.Get("$filter"), "displayName eq 'Dup'"):
		list(eng, map[string]any{"id": "55555555-5555-5555-5555-555555555555", "displayName": "Dup"})
	case path == "/groups/"+eng["id"].(string)+"/members":
		list(withType(ada, "user"), withType(alan, "user"), withType(eng, "group"))
	case path == "/groups/"+eng["id"].(string)+"/members/$count":
		io.WriteString(w, "3")
	case path == "/groups/"+eng["id"].(string)+"/transitiveMembers/$count":
		io.WriteString(w, "5")
	case path == "/groups/"+eng["id"].(string)+"/owners":
		list(withType(grace, "user"))
	case path == "/groups/"+eng["id"].(string):
		json.NewEncoder(w).Encode(eng)
	case path == "/users/ada@example.com/transitiveMemberOf" || path == "/me/memberOf":
		list(withType(eng, "group"), map[string]any{"@odata.type": "#microsoft.graph.directoryRole", "id": "r1", "displayName": "Global Reader"})
	case path == "/$batch":
		var body struct {
			Requests []struct{ ID, URL string } `json:"requests"`
		}
		json.NewDecoder(r.Body).Decode(&body)
		var resps []map[string]any
		for _, rq := range body.Requests {
			var v []any
			if strings.HasPrefix(rq.URL, "/users") {
				v = []any{ada}
			}
			if strings.HasPrefix(rq.URL, "/groups") {
				v = []any{eng}
			}
			if strings.HasPrefix(rq.URL, "/devices") {
				resps = append(resps, map[string]any{"id": rq.ID, "status": 403, "body": map[string]any{"error": map[string]any{"code": "Authorization_RequestDenied", "message": "no"}}})
				continue
			}
			resps = append(resps, map[string]any{"id": rq.ID, "status": 200, "body": map[string]any{"value": v}})
		}
		json.NewEncoder(w).Encode(map[string]any{"responses": resps})
	default:
		f.t.Logf("unhandled %s %s", r.Method, r.URL.String())
		w.WriteHeader(404)
		io.WriteString(w, `{"error":{"code":"Request_ResourceNotFound","message":"unhandled in fake"}}`)
	}
}

func setupFake(t *testing.T) *fakeGraph {
	t.Helper()
	f := &fakeGraph{t: t}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	t.Setenv("ENTRACTL_CONFIG_DIR", dir)
	t.Setenv("ENTRACTL_CACHE_DIR", dir)
	t.Setenv("ENTRACTL_GRAPH_URL", srv.URL)
	t.Setenv("ENTRACTL_AUTHORITY_URL", srv.URL)
	t.Setenv("ENTRACTL_ACCESS_TOKEN", "test-token")
	for _, k := range append([]string{"ENTRACTL_OUTPUT", "ENTRACTL_TOP", "ENTRACTL_TENANT", "ENTRACTL_CLIENT_ID", "ENTRACTL_CLOUD", "ENTRACTL_AUTH_MODE"}, ldapEnvKeys...) {
		t.Setenv(k, "")
	}
	return f
}

func runCLI(t *testing.T, args ...string) (string, string, int) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, "test", &out, &errb)
	return out.String(), errb.String(), code
}

func mustContain(t *testing.T, s string, subs ...string) {
	t.Helper()
	for _, sub := range subs {
		if !strings.Contains(s, sub) {
			t.Fatalf("expected %q in output:\n%s", sub, s)
		}
	}
}

func TestUserDetailByUPN(t *testing.T) {
	f := setupFake(t)
	out, errs, code := runCLI(t, "user", "ada@example.com")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	mustContain(t, out, "displayName:", "Ada Lovelace", "manager:", "Alan Turing")
	if len(f.requests) != 1 {
		t.Fatalf("expected a single round trip, got %d", len(f.requests))
	}
}

func TestUserSearchShowsList(t *testing.T) {
	f := setupFake(t)
	out, _, code := runCLI(t, "user", "a")
	if code != 0 {
		t.Fatal("exit", code)
	}
	mustContain(t, out, "NAME", "Ada Lovelace", "Alan Turing")
	last := f.requests[len(f.requests)-1]
	if last.Header.Get("ConsistencyLevel") != "eventual" {
		t.Fatal("search without ConsistencyLevel")
	}
}

func TestUserByDisplayNameExact(t *testing.T) {
	setupFake(t)
	out, errs, code := runCLI(t, "user", "Ada", "Lovelace")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	mustContain(t, out, "userPrincipalName:", "ada@example.com")
}

func TestUserNotFound(t *testing.T) {
	setupFake(t)
	_, errs, code := runCLI(t, "user", "nobody@example.com")
	if code != 1 {
		t.Fatalf("expected exit 1, got %d", code)
	}
	mustContain(t, errs, "not found")
}

func TestSearchFallbackToStartsWith(t *testing.T) {
	f := setupFake(t)
	f.rejectSearch = true
	out, errs, code := runCLI(t, "users", "ad")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	mustContain(t, out, "Ada Lovelace")
}

func TestUsersPagingAll(t *testing.T) {
	setupFake(t)
	out, _, code := runCLI(t, "users", "-a", "-o", "tsv")
	if code != 0 {
		t.Fatal("exit", code)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 4 || !strings.HasPrefix(lines[0], "id\tdisplayName") {
		t.Fatalf("unexpected TSV:\n%s", out)
	}
	out, errs, _ := runCLI(t, "users", "-n", "1", "-o", "json")
	mustContain(t, errs, "more available")
	var arr []map[string]any
	if err := json.Unmarshal([]byte(out), &arr); err != nil || len(arr) != 1 {
		t.Fatalf("bad JSON (%v): %s", err, out)
	}
}

func TestCount(t *testing.T) {
	setupFake(t)
	out, errs, code := runCLI(t, "users", "-c")
	if code != 0 || strings.TrimSpace(out) != "42" {
		t.Fatalf("exit %d out %q err %s", code, out, errs)
	}
}

func TestMembersAndGroupDetail(t *testing.T) {
	setupFake(t)
	out, errs, code := runCLI(t, "members", "Engineering")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	mustContain(t, out, "Ada Lovelace", "user", "group: Microsoft 365")

	out, errs, code = runCLI(t, "group", "Engineering")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	mustContain(t, out, "Microsoft 365", "3 direct, 5 including nested", "grace@example.com")
}

func TestAmbiguousGroup(t *testing.T) {
	setupFake(t)
	_, errs, code := runCLI(t, "members", "Dup")
	if code != 1 {
		t.Fatalf("expected exit 1, got %d", code)
	}
	mustContain(t, errs, "2 groups match", "ambiguous")
}

func TestMemberOfTransitive(t *testing.T) {
	setupFake(t)
	out, errs, code := runCLI(t, "memberof", "ada@example.com", "-t")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	mustContain(t, out, "Engineering", "directory role", "Global Reader")
}

func TestFindBatch(t *testing.T) {
	f := setupFake(t)
	out, errs, code := runCLI(t, "find", "ada")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	mustContain(t, out, "user", "Ada Lovelace", "group: Microsoft 365", "Engineering")
	mustContain(t, errs, "warning: device search failed")
	if len(f.requests) != 1 || f.requests[0].URL.Path != "/v1.0/$batch" {
		t.Fatalf("expected one $batch request, got %d", len(f.requests))
	}
}

func TestGetRaw(t *testing.T) {
	setupFake(t)
	out, _, code := runCLI(t, "get", "/me")
	if code != 0 {
		t.Fatal("exit", code)
	}
	var o map[string]any
	if err := json.Unmarshal([]byte(out), &o); err != nil || o["displayName"] != "Ada Lovelace" {
		t.Fatalf("bad JSON: %s", out)
	}
	out, _, _ = runCLI(t, "get", "/users", "-a", "-o", "table")
	mustContain(t, out, "DISPLAYNAME", "Grace Hopper")
}

func TestRetryOn401(t *testing.T) {
	f := setupFake(t)
	f.unauthorizedOnce = true
	_, errs, code := runCLI(t, "get", "/me")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
}

func TestUsageErrors(t *testing.T) {
	setupFake(t)
	if _, _, code := runCLI(t, "nope"); code != 2 {
		t.Fatal("unknown command should exit 2")
	}
	if _, _, code := runCLI(t, "users", "--bogus"); code != 2 {
		t.Fatal("unknown flag should exit 2")
	}
	if _, errs, code := runCLI(t, "user"); code != 2 || !strings.Contains(errs, "usage:") {
		t.Fatal("missing argument should print usage")
	}
}

func TestConfig(t *testing.T) {
	setupFake(t)
	if _, errs, code := runCLI(t, "config", "set", "output", "json"); code != 0 {
		t.Fatal(errs)
	}
	out, _, _ := runCLI(t, "config", "get", "output")
	if strings.TrimSpace(out) != "json" {
		t.Fatalf("got %q", out)
	}
	if _, _, code := runCLI(t, "config", "set", "output", "xml"); code == 0 {
		t.Fatal("invalid value accepted")
	}
	out, _, _ = runCLI(t, "users", "-n", "1")
	if !strings.HasPrefix(strings.TrimSpace(out), "[") {
		t.Fatalf("configured output not applied: %s", out)
	}
}

func TestParseArgs(t *testing.T) {
	o, err := parseArgs([]string{"users", "-n10", "--output=json", "-at", "jean", "-s", "id,mail", "--", "-x"})
	if err != nil {
		t.Fatal(err)
	}
	if o.Top != 10 || o.Output != "json" || !o.All || !o.Transitive || len(o.Select) != 2 {
		t.Fatalf("bad opts %+v", o)
	}
	if strings.Join(o.Args, " ") != "users jean -x" {
		t.Fatalf("bad args %v", o.Args)
	}
}

func TestSearchExprEscaping(t *testing.T) {
	got := searchExpr([]string{"displayName", "mail"}, `jo"hn`)
	if got != `"displayName:john" OR "mail:john"` {
		t.Fatalf("got %s", got)
	}
	if odataQuote("O'Brien") != "'O''Brien'" {
		t.Fatal("bad OData quoting")
	}
}

// The AI skill documents these JSON shapes; keep them stable.
func TestJSONShapesForSkill(t *testing.T) {
	setupFake(t)
	out, errs, code := runCLI(t, "user", "ada@example.com", "-o", "json")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	var u map[string]any
	if err := json.Unmarshal([]byte(out), &u); err != nil {
		t.Fatal(err)
	}
	if m, _ := u["manager"].(map[string]any); m == nil || m["displayName"] != "Alan Turing" {
		t.Fatalf("user JSON lacks manager: %s", out)
	}
	out, _, _ = runCLI(t, "members", "Engineering", "-o", "json")
	var arr []map[string]any
	if err := json.Unmarshal([]byte(out), &arr); err != nil || len(arr) != 3 || arr[0]["@odata.type"] != "#microsoft.graph.user" {
		t.Fatalf("members JSON: %s", out)
	}
	for k := range arr[0] {
		if strings.HasPrefix(k, "_") {
			t.Fatalf("computed field %q leaked into JSON", k)
		}
	}
	out, _, _ = runCLI(t, "find", "ada", "-o", "json")
	if !strings.Contains(out, `"entractlType"`) {
		t.Fatalf("find JSON lacks entractlType: %s", out)
	}
}
