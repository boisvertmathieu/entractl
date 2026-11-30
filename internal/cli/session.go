package cli

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/boisvertmathieu/entractl/internal/auth"
	"github.com/boisvertmathieu/entractl/internal/config"
	"github.com/boisvertmathieu/entractl/internal/graph"
	"github.com/boisvertmathieu/entractl/internal/output"
)

func loginCmd(ctx context.Context, a *App) error {
	if len(a.Opts.Args) > 0 {
		return usagef("unexpected argument %q", a.Opts.Args[0])
	}
	if a.Opts.LDAP || (a.Cfg.Backend == "ldap" && !a.Opts.Device && !a.Opts.Az) {
		return ldapLoginCmd(ctx, a)
	}
	var t *auth.Token
	var err error
	switch {
	case a.Opts.Az:
		t, err = a.Auth.LoginAzureCLI(ctx)
		if err == nil {
			// Persist the mode so tokens keep coming from the Azure CLI.
			if fc, ferr := config.LoadFile(); ferr == nil {
				fc.AuthMode = "az"
				_ = fc.Save()
			}
		}
	case a.Opts.Device:
		t, err = a.Auth.LoginDevice(ctx, a.Stderr)
	default:
		a.Auth.AuthMode = ""
		t, err = a.Auth.LoginBrowser(ctx, a.Opts.User, a.Stderr)
		if errors.Is(err, auth.ErrNoBrowser) {
			fmt.Fprintln(a.Stderr, "No browser available, falling back to device code sign-in.")
			t, err = a.Auth.LoginDevice(ctx, a.Stderr)
		}
	}
	if err != nil {
		return fmt.Errorf("sign-in failed: %w%s", err, blockedClientHint(err, a.Cfg.ClientID))
	}
	if fc, ferr := config.LoadFile(); ferr == nil && (fc.Backend != "" || (!a.Opts.Az && fc.AuthMode != "")) {
		fc.Backend = "" // an explicit Graph sign-in makes Graph the backend again
		if !a.Opts.Az {
			fc.AuthMode = ""
		}
		_ = fc.Save()
	}
	who := t.Username
	if t.Name != "" {
		who = fmt.Sprintf("%s (%s)", t.Name, t.Username)
	}
	fmt.Fprintf(a.Stderr, "Signed in as %s, tenant %s.\n", who, t.TenantID)
	return nil
}

func logoutCmd(_ context.Context, a *App) error {
	if err := auth.DeleteToken(); err != nil {
		return err
	}
	if fc, err := config.LoadFile(); err == nil && fc.AuthMode == "az" {
		fc.AuthMode = ""
		_ = fc.Save()
	}
	fmt.Fprintln(a.Stderr, "Signed out: cached credentials deleted.")
	if a.useLDAP() {
		fmt.Fprintln(a.Stderr, "The LDAP backend stores no credentials: it uses your Windows session, or asks for the password each time.")
	}
	return nil
}

// blockedAppCodes are Entra errors meaning the sign-in application itself is
// blocked or not allowed for the user (Conditional Access, assignment, consent).
var blockedAppCodes = []string{"AADSTS53003", "AADSTS50105", "AADSTS500014", "AADSTS7000112", "AADSTS65001", "AADSTS65004"}

// blockedClientHint explains what to do when the default client is refused.
func blockedClientHint(err error, clientID string) string {
	if clientID != "" && clientID != auth.DefaultClientID {
		return ""
	}
	msg := err.Error()
	for _, c := range blockedAppCodes {
		if strings.Contains(msg, c) {
			return "\nhint: entractl signs in to Entra ID as the \"Microsoft Azure CLI\" public client, which your organization appears to block." +
				"\n  - To query on-premises Active Directory directly (like AD Explorer or Get-ADUser), with no Azure involved: entractl login --ldap" +
				"\n  - To query Entra ID, ask your administrators for an app registration, then: entractl config set client_id <application-id>"
		}
	}
	return ""
}

func whoamiCmd(ctx context.Context, a *App) error {
	if _, err := a.Auth.AccessToken(ctx, false); err != nil {
		return err
	}
	t, _ := a.Auth.Cached()
	info := graph.Object{}
	if t != nil {
		info["username"] = t.Username
		info["name"] = t.Name
		info["objectId"] = t.ObjectID
		info["tenantId"] = t.TenantID
		info["clientId"] = t.ClientID
		info["signIn"] = t.Source
		info["tokenExpires"] = t.ExpiresAt.Format(time.RFC3339)
	}
	var wg sync.WaitGroup
	var me, org graph.Object
	var meErr error
	wg.Add(2)
	go func() {
		defer wg.Done()
		me, meErr = a.Graph.Get(ctx, "/me", url.Values{"$select": {"id,displayName,userPrincipalName,jobTitle"}}, false)
	}()
	go func() {
		defer wg.Done()
		items, _, err := a.Graph.List(ctx, "/organization", url.Values{"$select": {"id,displayName,verifiedDomains"}}, false, 1)
		if err == nil && len(items) > 0 {
			org = items[0]
		}
	}()
	wg.Wait()
	if meErr != nil {
		return meErr
	}
	info["name"] = me["displayName"]
	info["username"] = me["userPrincipalName"]
	info["objectId"] = me["id"]
	info["jobTitle"] = me["jobTitle"]
	if org != nil {
		info["tenant"] = org["displayName"]
		if doms, ok := org["verifiedDomains"].([]any); ok {
			for _, d := range doms {
				if m, ok := d.(map[string]any); ok && m["isDefault"] == true {
					info["defaultDomain"] = m["name"]
				}
			}
		}
	}
	info["graph"] = a.Graph.BaseURL
	return a.Out.Detail(info, fields("name", "username", "jobTitle", "objectId", "tenant", "defaultDomain", "tenantId",
		"clientId|client", "signIn|sign-in", "tokenExpires|token expires", "graph"))
}

func configCmd(_ context.Context, a *App) error {
	args := a.Opts.Args
	if len(args) == 0 {
		args = []string{"list"}
	}
	fc, err := config.LoadFile()
	if err != nil {
		return err
	}
	switch args[0] {
	case "list", "ls":
		rows := []graph.Object{}
		for _, k := range config.SortedKeys() {
			v, _ := fc.Get(k)
			if v == "" && a.Out.Format == "table" {
				v = "(default)"
			}
			rows = append(rows, graph.Object{"key": k, "value": v, "description": config.Keys[k]})
		}
		return a.Out.List(rows, []output.Col{{Header: "KEY", Field: "key"}, {Header: "VALUE", Field: "value"}, {Header: "DESCRIPTION", Field: "description"}},
			[]string{"key", "value", "description"})
	case "get":
		if len(args) != 2 {
			return usagef("config get <key>")
		}
		v, err := fc.Get(args[1])
		if err != nil {
			return err
		}
		fmt.Fprintln(a.Stdout, v)
		return nil
	case "set":
		if len(args) < 3 {
			return usagef("config set <key> <value>")
		}
		if err := fc.Set(args[1], strings.Join(args[2:], " ")); err != nil {
			return err
		}
		return fc.Save()
	case "unset":
		if len(args) != 2 {
			return usagef("config unset <key>")
		}
		if err := fc.Set(args[1], ""); err != nil {
			return err
		}
		return fc.Save()
	case "path":
		fmt.Fprintf(a.Stdout, "config: %s/config.json\ntokens: %s\n", config.Dir(), auth.CachePath())
		return nil
	}
	return usagef("unknown config action %q", args[0])
}
