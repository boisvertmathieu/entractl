package auth

import (
	"os"
	"strings"
)

// DefaultClientID is the well-known public client ID of the Azure CLI. It is a
// multi-tenant first-party application that is pre-authorized for delegated
// Microsoft Graph access in every tenant, supports the device code flow and
// http://localhost redirects, so no app registration is needed to sign in.
// Override it with `entractl config set client_id <id>`.
const DefaultClientID = "04b07795-8ddb-461a-bbee-02f9e1bf7b46"

// Cloud describes the endpoints of a Microsoft national cloud.
type Cloud struct {
	Name      string
	Authority string // e.g. https://login.microsoftonline.com
	Graph     string // e.g. https://graph.microsoft.com
}

var clouds = map[string]Cloud{
	"global":    {"global", "https://login.microsoftonline.com", "https://graph.microsoft.com"},
	"usgov":     {"usgov", "https://login.microsoftonline.us", "https://graph.microsoft.us"},
	"usgov-dod": {"usgov-dod", "https://login.microsoftonline.us", "https://dod-graph.microsoft.us"},
	"china":     {"china", "https://login.chinacloudapi.cn", "https://microsoftgraph.chinacloudapi.cn"},
}

// LookupCloud returns the endpoints for a cloud name ("" means global).
// ENTRACTL_AUTHORITY_URL and ENTRACTL_GRAPH_URL override the endpoints, which
// is useful behind reverse proxies and for testing.
func LookupCloud(name string) Cloud {
	c, ok := clouds[name]
	if !ok {
		c = clouds["global"]
	}
	if v := os.Getenv("ENTRACTL_AUTHORITY_URL"); v != "" {
		c.Authority = strings.TrimRight(v, "/")
	}
	if v := os.Getenv("ENTRACTL_GRAPH_URL"); v != "" {
		c.Graph = strings.TrimRight(v, "/")
	}
	return c
}

// Scope returns the OAuth scope string requesting Graph access plus a
// refresh token and ID token.
func (c Cloud) Scope() string {
	return c.Graph + "/.default offline_access openid profile"
}
