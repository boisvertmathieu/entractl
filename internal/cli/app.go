// Package cli implements the entractl command line.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/boisvertmathieu/entractl/internal/auth"
	"github.com/boisvertmathieu/entractl/internal/config"
	"github.com/boisvertmathieu/entractl/internal/graph"
	"github.com/boisvertmathieu/entractl/internal/ldap"
	"github.com/boisvertmathieu/entractl/internal/output"
)

// App is the state shared by commands.
type App struct {
	Opts      *Opts
	Cfg       *config.Config
	Auth      *auth.Manager
	Graph     *graph.Client
	Out       *output.Printer
	Stdout    io.Writer
	Stderr    io.Writer
	Version   string
	stderrTTY bool

	ldapDir  ldap.Directory
	ldapInfo *ldap.Info
	ldapBase string
}

type command struct {
	name    string
	aliases []string
	usage   string
	summary string
	group   string
	run     func(ctx context.Context, a *App) error
	// ldapRun implements the command for the LDAP backend; nil means the
	// command is Graph-only (see ldapUnavailable) unless anyBackend is set.
	ldapRun    func(ctx context.Context, a *App) error
	anyBackend bool
}

var commands []*command

func init() {
	commands = []*command{
		{name: "user", aliases: []string{"u"}, usage: "user <name|upn|mail|id|me>", summary: "Show a user (or search if several match)", group: "Query", run: showCmd(userKind)},
		{name: "users", usage: "users [search]", summary: "List or search users", group: "Query", run: listCmd(userKind)},
		{name: "group", aliases: []string{"g"}, usage: "group <name|mail|id>", summary: "Show a group with member and owner counts", group: "Query", run: showCmd(groupKind)},
		{name: "groups", usage: "groups [search]", summary: "List or search groups", group: "Query", run: listCmd(groupKind)},
		{name: "members", aliases: []string{"m"}, usage: "members <group> [-t]", summary: "List group members (-t: nested members too)", group: "Query", run: membersCmd},
		{name: "memberof", aliases: []string{"mo"}, usage: "memberof <user|me> [-t]", summary: "List groups and roles of a user (-t: nested)", group: "Query", run: memberOfCmd},
		{name: "owners", usage: "owners [group|app|sp] <name|id>", summary: "List owners of a group, app or service principal", group: "Query", run: ownersCmd},
		{name: "manager", usage: "manager <user|me> [--chain]", summary: "Show a user's manager (--chain: up to the top)", group: "Query", run: managerCmd},
		{name: "reports", usage: "reports <user|me>", summary: "List a user's direct reports", group: "Query", run: reportsCmd},
		{name: "device", usage: "device <name|id>", summary: "Show a device", group: "Query", run: showCmd(deviceKind)},
		{name: "devices", usage: "devices [search]", summary: "List or search devices", group: "Query", run: listCmd(deviceKind)},
		{name: "sp", usage: "sp <name|appId|id>", summary: "Show a service principal (enterprise application)", group: "Query", run: showCmd(spKind)},
		{name: "sps", usage: "sps [search]", summary: "List or search service principals", group: "Query", run: listCmd(spKind)},
		{name: "app", usage: "app <name|appId|id>", summary: "Show an app registration with secret/cert expiry", group: "Query", run: showCmd(appKind)},
		{name: "apps", usage: "apps [search]", summary: "List or search app registrations", group: "Query", run: listCmd(appKind)},
		{name: "roles", usage: "roles [role]", summary: "List active directory roles, or members of one", group: "Query", run: rolesCmd},
		{name: "find", aliases: []string{"f", "search"}, usage: "find <text>", summary: "Search users, groups, apps and devices at once", group: "Query", run: findCmd},
		{name: "get", usage: "get <graph-path> [-q k=v]", summary: "Raw GET on any Microsoft Graph path (JSON)", group: "Query", run: getCmd},
		{name: "ldap", usage: "ldap <filter> [-s attrs] [-q base=DN]", summary: "Raw search in on-premises Active Directory (JSON)", group: "Query", run: ldapRawCmd, anyBackend: true},
		{name: "login", usage: "login [--ldap|--device|--az] [-u user]", summary: "Sign in (browser by default; --ldap: Active Directory)", group: "Session", run: loginCmd, anyBackend: true},
		{name: "logout", usage: "logout", summary: "Delete cached credentials", group: "Session", run: logoutCmd, anyBackend: true},
		{name: "whoami", usage: "whoami", summary: "Show the signed-in account and tenant", group: "Session", run: whoamiCmd},
		{name: "config", usage: "config [get|set|unset|list|path] [key] [value]", summary: "Show or change settings", group: "Other", run: configCmd, anyBackend: true},
		{name: "completion", usage: "completion bash|zsh", summary: "Print a shell completion script", group: "Other", run: completionCmd, anyBackend: true},
		{name: "version", usage: "version", summary: "Print the version", group: "Other", run: func(_ context.Context, a *App) error {
			fmt.Fprintf(a.Stdout, "entractl %s\n", a.Version)
			return nil
		}, anyBackend: true},
		{name: "help", usage: "help [command]", summary: "Show help", group: "Other", run: helpCmd, anyBackend: true},
	}
	ldapRuns := map[string]func(context.Context, *App) error{
		"user": ldapShowCmd(ldapUserKind), "users": ldapListCmd(ldapUserKind),
		"group": ldapShowCmd(ldapGroupKind), "groups": ldapListCmd(ldapGroupKind),
		"device": ldapShowCmd(ldapComputerKind), "devices": ldapListCmd(ldapComputerKind),
		"members": ldapMembersCmd, "memberof": ldapMemberOfCmd, "owners": ldapOwnersCmd,
		"manager": ldapManagerCmd, "reports": ldapReportsCmd, "find": ldapFindCmd, "whoami": ldapWhoamiCmd,
	}
	for _, c := range commands {
		c.ldapRun = ldapRuns[c.name]
	}
}

func lookupCommand(name string) *command {
	for _, c := range commands {
		if c.name == name {
			return c
		}
		for _, al := range c.aliases {
			if al == name {
				return c
			}
		}
	}
	return nil
}

// Run executes the CLI and returns the process exit code.
func Run(args []string, version string) int {
	return run(args, version, os.Stdout, os.Stderr)
}

func run(args []string, version string, stdout, stderr io.Writer) int {
	opts, err := parseArgs(args)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	a := &App{Opts: opts, Stdout: stdout, Stderr: stderr, Version: version}
	if opts.Version {
		fmt.Fprintf(stdout, "entractl %s\n", version)
		return 0
	}
	if len(opts.Args) == 0 {
		printUsage(stdout)
		return 0
	}
	cmd := lookupCommand(opts.Args[0])
	if cmd == nil {
		fmt.Fprintf(stderr, "error: unknown command %q (see 'entractl help')\n", opts.Args[0])
		return 2
	}
	opts.Args = opts.Args[1:]
	if opts.Help {
		printCommandHelp(stdout, cmd)
		return 0
	}
	if err := a.setup(); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	runFn := cmd.run
	if a.useLDAP() && !cmd.anyBackend {
		if cmd.ldapRun == nil {
			fmt.Fprintf(stderr, "error: '%s' is not available with the LDAP backend: %s\n", cmd.name, ldapUnavailable[cmd.name])
			return 1
		}
		runFn = cmd.ldapRun
	}
	defer a.closeLDAP()
	if err := runFn(ctx, a); err != nil {
		if errors.Is(err, context.Canceled) {
			return 130
		}
		var ue usageError
		if errors.As(err, &ue) {
			fmt.Fprintf(stderr, "error: %s\nusage: entractl %s\n", ue.msg, cmd.usage)
			return 2
		}
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return 0
}

type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

func usagef(format string, a ...any) error { return usageError{fmt.Sprintf(format, a...)} }

func newHTTPClient() *http.Client {
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          20,
		MaxIdleConnsPerHost:   20,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	return &http.Client{Transport: tr, Timeout: 120 * time.Second}
}

func (a *App) setup() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	a.Cfg = cfg
	stdoutFile, _ := a.Stdout.(*os.File)
	stderrFile, _ := a.Stderr.(*os.File)
	stdoutTTY := stdoutFile != nil && output.IsTerminal(stdoutFile)
	a.stderrTTY = stderrFile != nil && output.IsTerminal(stderrFile)

	format := a.Opts.Output
	if format == "" {
		format = cfg.Output
	}
	if format == "" {
		format = "table"
	}
	width := 0
	if stdoutTTY {
		width = output.TermWidth(stdoutFile)
		if width == 0 {
			width, _ = strconv.Atoi(os.Getenv("COLUMNS"))
		}
	}
	a.Out = &output.Printer{
		W:         a.Stdout,
		Format:    format,
		NoHeaders: a.Opts.NoHeaders,
		Width:     width,
		Color:     stdoutTTY && os.Getenv("NO_COLOR") == "",
		Pretty:    stdoutTTY,
	}

	cloud := auth.LookupCloud(cfg.Cloud)
	httpc := newHTTPClient()
	var debug func(string, ...any)
	if a.Opts.Debug {
		debug = func(f string, args ...any) { fmt.Fprintf(a.Stderr, "debug: "+f+"\n", args...) }
	}
	tenant := cfg.Tenant
	if a.Opts.Tenant != "" {
		tenant = a.Opts.Tenant
	}
	a.Auth = &auth.Manager{Cloud: cloud, ClientID: cfg.ClientID, Tenant: tenant, AuthMode: cfg.AuthMode, HTTP: httpc, Debug: debug}
	ver := "/v1.0"
	if a.Opts.Beta {
		ver = "/beta"
	}
	a.Graph = &graph.Client{HTTP: httpc, BaseURL: cloud.Graph + ver, Tokens: a.Auth, UserAgent: "entractl/" + a.Version, Debug: debug}
	return nil
}

// limit returns how many results to fetch (0 = all).
func (a *App) limit() int {
	if a.Opts.All {
		return 0
	}
	if a.Opts.Top > 0 {
		return a.Opts.Top
	}
	if a.Cfg != nil && a.Cfg.Top > 0 {
		return a.Cfg.Top
	}
	return 100
}

// pageSize returns the $top value to request.
func (a *App) pageSize() int {
	l := a.limit()
	if l == 0 || l > 999 {
		return 999
	}
	return l
}

// hint prints an informational message on stderr when it is a terminal.
func (a *App) hint(format string, args ...any) {
	if a.stderrTTY {
		fmt.Fprintf(a.Stderr, format+"\n", args...)
	}
}

// moreHint always goes to stderr (even when piped) so that scripts and
// agents know a result was truncated; stdout stays clean for parsing.
func (a *App) moreHint(n int, more bool) {
	if more {
		fmt.Fprintf(a.Stderr, "(%d results shown, more available: use -a for all or -n N)\n", n)
	}
}

func printUsage(w io.Writer) {
	var b strings.Builder
	b.WriteString("entractl - query Microsoft Entra ID or on-premises Active Directory from the terminal\n\nUsage: entractl <command> [arguments] [flags]\n")
	for _, g := range []string{"Query", "Session", "Other"} {
		fmt.Fprintf(&b, "\n%s commands:\n", g)
		for _, c := range commands {
			if c.group != g {
				continue
			}
			fmt.Fprintf(&b, "  %-44s %s\n", c.usage, c.summary)
		}
	}
	b.WriteString("\nFlags:\n")
	for _, f := range flagSpecs {
		name := "--" + f.long
		if f.short != "" {
			name = "-" + f.short + ", " + name
		}
		if f.value {
			name += " <v>"
		}
		fmt.Fprintf(&b, "  %-22s %s\n", name, f.help)
	}
	b.WriteString(`
Examples:
  entractl login                      Sign in through the browser
  entractl login --ldap               Use on-premises Active Directory instead (no Azure)
  entractl user jean tremblay         Find a user by name (no quotes needed)
  entractl memberof me -t             All my groups, including nested ones
  entractl members "Finance" -o csv   Export group members as CSV
  entractl find payroll               Search every object type at once
  entractl get /me/ownedObjects       Any Graph endpoint
`)
	io.WriteString(w, b.String()) //nolint:errcheck
}

func printCommandHelp(w io.Writer, c *command) {
	fmt.Fprintf(w, "Usage: entractl %s\n\n%s\n", c.usage, c.summary)
	if len(c.aliases) > 0 {
		fmt.Fprintf(w, "Aliases: %s\n", strings.Join(c.aliases, ", "))
	}
	fmt.Fprintln(w, "\nRun 'entractl help' for the list of flags.")
}

func helpCmd(_ context.Context, a *App) error {
	if len(a.Opts.Args) > 0 {
		if c := lookupCommand(a.Opts.Args[0]); c != nil {
			printCommandHelp(a.Stdout, c)
			return nil
		}
		return usagef("unknown command %q", a.Opts.Args[0])
	}
	printUsage(a.Stdout)
	return nil
}
