// Package config loads and stores entractl settings.
//
// Settings live in $XDG_CONFIG_HOME/entractl/config.json (default
// ~/.config/entractl/config.json). Every setting can be overridden with an
// ENTRACTL_<KEY> environment variable.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Config holds user settings. Empty values mean "use the default".
type Config struct {
	Tenant   string `json:"tenant,omitempty"`
	ClientID string `json:"client_id,omitempty"`
	Cloud    string `json:"cloud,omitempty"`
	Output   string `json:"output,omitempty"`
	Top      int    `json:"top,omitempty"`
	AuthMode string `json:"auth_mode,omitempty"`

	Backend         string `json:"backend,omitempty"`
	LDAPServer      string `json:"ldap_server,omitempty"`
	LDAPBase        string `json:"ldap_base,omitempty"`
	LDAPAuth        string `json:"ldap_auth,omitempty"`
	LDAPTLS         string `json:"ldap_tls,omitempty"`
	LDAPUser        string `json:"ldap_user,omitempty"`
	LDAPCAFile      string `json:"ldap_ca_file,omitempty"`
	LDAPPasswordCmd string `json:"ldap_password_cmd,omitempty"`
}

// Keys documents the supported settings.
var Keys = map[string]string{
	"tenant":    "Tenant ID or domain used at login (default: organizations)",
	"client_id": "Public client application ID used for sign-in",
	"cloud":     "National cloud: global, usgov, usgov-dod, china",
	"output":    "Default output format: table, json, tsv, csv",
	"top":       "Default number of results for list commands",
	"auth_mode": "Graph sign-in mode: entractl (built-in) or az (reuse Azure CLI)",

	"backend":           "Directory to query: graph (Entra ID, default) or ldap (on-premises Active Directory)",
	"ldap_server":       "LDAP: domain or domain controller (default: Windows picks a DC; simple bind: DNS discovery)",
	"ldap_base":         "LDAP: search base DN (default: the domain's defaultNamingContext)",
	"ldap_auth":         "LDAP: windows (current Windows session through PowerShell, default under WSL) or simple",
	"ldap_tls":          "LDAP simple bind: ldaps (default, port 636), starttls (port 389) or none",
	"ldap_user":         "LDAP simple bind: account, e.g. jean.tremblay@corp.example.com or CORP\\jtremblay",
	"ldap_ca_file":      "LDAP simple bind: PEM file of the CA that signed the domain controller certificates",
	"ldap_password_cmd": "LDAP simple bind: command printing the password (default: prompt)",
}

// SortedKeys returns the setting names in alphabetical order.
func SortedKeys() []string {
	out := make([]string, 0, len(Keys))
	for k := range Keys {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Dir returns the configuration directory.
func Dir() string {
	if d := os.Getenv("ENTRACTL_CONFIG_DIR"); d != "" {
		return d
	}
	if d := os.Getenv("XDG_CONFIG_HOME"); d != "" {
		return filepath.Join(d, "entractl")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ".entractl"
	}
	return filepath.Join(home, ".config", "entractl")
}

func path() string { return filepath.Join(Dir(), "config.json") }

// LoadFile reads the configuration file only (no environment overrides).
func LoadFile() (*Config, error) {
	c := &Config{}
	b, err := os.ReadFile(path())
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("invalid config file %s: %w", path(), err)
	}
	return c, nil
}

// Load reads the configuration file and applies environment overrides.
func Load() (*Config, error) {
	c, err := LoadFile()
	if err != nil {
		return nil, err
	}
	for _, k := range SortedKeys() {
		if v, ok := os.LookupEnv("ENTRACTL_" + strings.ToUpper(k)); ok && v != "" {
			if err := c.Set(k, v); err != nil {
				return nil, fmt.Errorf("ENTRACTL_%s: %w", strings.ToUpper(k), err)
			}
		}
	}
	return c, nil
}

// Save writes the configuration file.
func (c *Config) Save() error {
	if err := os.MkdirAll(Dir(), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(path(), append(b, '\n'), 0o600)
}

// Get returns the value of a setting.
func (c *Config) Get(key string) (string, error) {
	switch key {
	case "tenant":
		return c.Tenant, nil
	case "client_id":
		return c.ClientID, nil
	case "cloud":
		return c.Cloud, nil
	case "output":
		return c.Output, nil
	case "top":
		if c.Top == 0 {
			return "", nil
		}
		return strconv.Itoa(c.Top), nil
	case "auth_mode":
		return c.AuthMode, nil
	case "backend":
		return c.Backend, nil
	case "ldap_server":
		return c.LDAPServer, nil
	case "ldap_base":
		return c.LDAPBase, nil
	case "ldap_auth":
		return c.LDAPAuth, nil
	case "ldap_tls":
		return c.LDAPTLS, nil
	case "ldap_user":
		return c.LDAPUser, nil
	case "ldap_ca_file":
		return c.LDAPCAFile, nil
	case "ldap_password_cmd":
		return c.LDAPPasswordCmd, nil
	}
	return "", fmt.Errorf("unknown setting %q (valid: %s)", key, strings.Join(SortedKeys(), ", "))
}

// Set changes a setting. An empty value resets it to the default.
func (c *Config) Set(key, val string) error {
	val = strings.TrimSpace(val)
	switch key {
	case "tenant":
		c.Tenant = val
	case "client_id":
		c.ClientID = val
	case "cloud":
		if val != "" && !oneOf(val, "global", "usgov", "usgov-dod", "china") {
			return fmt.Errorf("invalid cloud %q (global, usgov, usgov-dod, china)", val)
		}
		c.Cloud = val
	case "output":
		if val != "" && !oneOf(val, "table", "json", "tsv", "csv") {
			return fmt.Errorf("invalid output %q (table, json, tsv, csv)", val)
		}
		c.Output = val
	case "top":
		if val == "" {
			c.Top = 0
			return nil
		}
		n, err := strconv.Atoi(val)
		if err != nil || n < 1 {
			return fmt.Errorf("invalid top %q (positive integer)", val)
		}
		c.Top = n
	case "auth_mode":
		if val == "entractl" {
			val = ""
		}
		if val != "" && val != "az" {
			return fmt.Errorf("invalid auth_mode %q (entractl, az)", val)
		}
		c.AuthMode = val
	case "backend":
		if val == "graph" {
			val = ""
		}
		if val != "" && val != "ldap" {
			return fmt.Errorf("invalid backend %q (graph, ldap)", val)
		}
		c.Backend = val
	case "ldap_server":
		c.LDAPServer = val
	case "ldap_base":
		c.LDAPBase = val
	case "ldap_auth":
		if val != "" && !oneOf(val, "windows", "simple") {
			return fmt.Errorf("invalid ldap_auth %q (windows, simple)", val)
		}
		c.LDAPAuth = val
	case "ldap_tls":
		if val != "" && !oneOf(val, "ldaps", "starttls", "none") {
			return fmt.Errorf("invalid ldap_tls %q (ldaps, starttls, none)", val)
		}
		c.LDAPTLS = val
	case "ldap_user":
		c.LDAPUser = val
	case "ldap_ca_file":
		c.LDAPCAFile = val
	case "ldap_password_cmd":
		c.LDAPPasswordCmd = val
	default:
		return fmt.Errorf("unknown setting %q (valid: %s)", key, strings.Join(SortedKeys(), ", "))
	}
	return nil
}

func oneOf(v string, opts ...string) bool {
	for _, o := range opts {
		if v == o {
			return true
		}
	}
	return false
}

// WriteFileAtomic writes data to a temp file and renames it into place.
func WriteFileAtomic(name string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(name), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), name)
}
