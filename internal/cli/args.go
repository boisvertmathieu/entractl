package cli

import (
	"fmt"
	"strconv"
	"strings"
)

// Opts holds parsed command-line flags.
type Opts struct {
	Output     string
	Top        int
	All        bool
	Select     []string
	Filter     string
	OrderBy    string
	Count      bool
	Transitive bool
	Query      []string
	Tenant     string
	Device     bool
	Az         bool
	LDAP       bool
	Chain      bool
	Beta       bool
	NoHeaders  bool
	Debug      bool
	Help       bool
	Version    bool
	User       string
	Args       []string
}

type flagSpec struct {
	long, short string
	value       bool
	help        string
	set         func(o *Opts, v string) error
}

var flagSpecs = []flagSpec{
	{"output", "o", true, "Output format: table, json, tsv, csv", func(o *Opts, v string) error {
		switch v {
		case "table", "json", "tsv", "csv":
			o.Output = v
			return nil
		}
		return fmt.Errorf("invalid output %q (table, json, tsv, csv)", v)
	}},
	{"top", "n", true, "Maximum number of results", func(o *Opts, v string) error {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return fmt.Errorf("invalid --top %q", v)
		}
		o.Top = n
		return nil
	}},
	{"all", "a", false, "Fetch all results (follow paging)", func(o *Opts, _ string) error { o.All = true; return nil }},
	{"select", "s", true, "Comma-separated properties to return", func(o *Opts, v string) error {
		for _, f := range strings.Split(v, ",") {
			if f = strings.TrimSpace(f); f != "" {
				o.Select = append(o.Select, f)
			}
		}
		return nil
	}},
	{"filter", "f", true, "OData $filter expression", func(o *Opts, v string) error { o.Filter = v; return nil }},
	{"orderby", "", true, "OData $orderby expression", func(o *Opts, v string) error { o.OrderBy = v; return nil }},
	{"count", "c", false, "Only print the number of results", func(o *Opts, _ string) error { o.Count = true; return nil }},
	{"transitive", "t", false, "Include nested (transitive) memberships", func(o *Opts, _ string) error { o.Transitive = true; return nil }},
	{"query", "q", true, "Extra query parameter key=value (get)", func(o *Opts, v string) error {
		if !strings.Contains(v, "=") {
			return fmt.Errorf("invalid --query %q (expected key=value)", v)
		}
		o.Query = append(o.Query, v)
		return nil
	}},
	{"tenant", "", true, "Tenant ID or domain (login)", func(o *Opts, v string) error { o.Tenant = v; return nil }},
	{"user", "u", true, "Account for sign-in (login; LDAP simple bind: ldap_user)", func(o *Opts, v string) error { o.User = v; return nil }},
	{"device", "", false, "Use the device code flow (login)", func(o *Opts, _ string) error { o.Device = true; return nil }},
	{"az", "", false, "Reuse the Azure CLI session (login)", func(o *Opts, _ string) error { o.Az = true; return nil }},
	{"ldap", "", false, "Query on-premises Active Directory over LDAP (login: make it the default)", func(o *Opts, _ string) error { o.LDAP = true; return nil }},
	{"chain", "", false, "Show the whole management chain (manager)", func(o *Opts, _ string) error { o.Chain = true; return nil }},
	{"beta", "", false, "Use the Graph beta endpoint", func(o *Opts, _ string) error { o.Beta = true; return nil }},
	{"no-headers", "H", false, "Omit table/TSV/CSV headers", func(o *Opts, _ string) error { o.NoHeaders = true; return nil }},
	{"debug", "", false, "Print HTTP requests and timings to stderr", func(o *Opts, _ string) error { o.Debug = true; return nil }},
	{"help", "h", false, "Show help", func(o *Opts, _ string) error { o.Help = true; return nil }},
	{"version", "V", false, "Show version", func(o *Opts, _ string) error { o.Version = true; return nil }},
}

func findFlag(name string, short bool) *flagSpec {
	for i := range flagSpecs {
		f := &flagSpecs[i]
		if (short && f.short == name) || (!short && f.long == name) {
			return f
		}
	}
	return nil
}

// parseArgs parses flags anywhere on the command line. Positional arguments
// are returned in Opts.Args. "--" ends flag parsing.
func parseArgs(args []string) (*Opts, error) {
	o := &Opts{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			o.Args = append(o.Args, args[i+1:]...)
			break
		}
		if len(a) < 2 || a[0] != '-' || isNumber(a) {
			o.Args = append(o.Args, a)
			continue
		}
		var name, val string
		hasVal := false
		short := !strings.HasPrefix(a, "--")
		if short {
			name = a[1:]
			if len(name) > 1 { // -n10 or -ojson
				if f := findFlag(name[:1], true); f != nil && f.value {
					name, val, hasVal = name[:1], name[1:], true
					val = strings.TrimPrefix(val, "=")
				}
			}
		} else {
			name = a[2:]
			if j := strings.IndexByte(name, '='); j >= 0 {
				name, val, hasVal = name[:j], name[j+1:], true
			}
		}
		f := findFlag(name, short)
		if f == nil && short && len(name) > 1 {
			// combined boolean short flags, e.g. -at
			ok := true
			for _, ch := range name {
				g := findFlag(string(ch), true)
				if g == nil || g.value {
					ok = false
					break
				}
			}
			if ok {
				for _, ch := range name {
					findFlag(string(ch), true).set(o, "") //nolint:errcheck
				}
				continue
			}
		}
		if f == nil {
			return nil, fmt.Errorf("unknown flag %s (see 'entractl --help')", a)
		}
		if f.value && !hasVal {
			if i+1 >= len(args) {
				return nil, fmt.Errorf("flag %s needs a value", a)
			}
			i++
			val = args[i]
		}
		if err := f.set(o, val); err != nil {
			return nil, err
		}
	}
	return o, nil
}

func isNumber(s string) bool {
	_, err := strconv.ParseFloat(s, 64)
	return err == nil
}
