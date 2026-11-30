package cli

import (
	"strings"

	"github.com/boisvertmathieu/entractl/internal/output"
)

// Kind describes a directory object type and how to show it.
type Kind struct {
	Name        string
	Plural      string
	Path        string
	Select      []string // properties fetched for lists (and TSV/CSV/JSON)
	Table       []output.Col
	Detail      []output.Field
	Expand      string   // $expand for detail view
	SearchProps []string // properties for $search (empty: $search unsupported)
	FilterProps []string // properties for startswith fallback
	NoTop       bool     // collection does not support $top
	Compute     func(o map[string]any)
}

var userKind = &Kind{
	Name: "user", Plural: "users", Path: "/users",
	Select: []string{"id", "displayName", "userPrincipalName", "mail", "jobTitle", "department", "officeLocation", "accountEnabled", "userType"},
	Table: []output.Col{
		{Header: "NAME", Field: "displayName"},
		{Header: "UPN", Field: "userPrincipalName"},
		{Header: "TITLE", Field: "jobTitle"},
		{Header: "DEPARTMENT", Field: "department"},
		{Header: "ENABLED", Field: "accountEnabled"},
	},
	Detail: fields(
		"id", "displayName", "givenName", "surname", "userPrincipalName", "mail", "jobTitle", "department",
		"companyName", "officeLocation", "employeeId", "employeeType", "manager.displayName|manager",
		"manager.userPrincipalName|manager UPN", "mobilePhone", "businessPhones", "streetAddress", "city", "state",
		"country", "usageLocation", "preferredLanguage", "userType", "accountEnabled", "createdDateTime",
		"lastPasswordChangeDateTime", "onPremisesSyncEnabled", "onPremisesSamAccountName", "onPremisesDomainName",
		"onPremisesLastSyncDateTime", "onPremisesDistinguishedName", "otherMails", "proxyAddresses",
	),
	Expand:      "manager($select=id,displayName,userPrincipalName)",
	SearchProps: []string{"displayName", "mail", "userPrincipalName"},
	FilterProps: []string{"displayName", "userPrincipalName", "mail"},
}

var groupKind = &Kind{
	Name: "group", Plural: "groups", Path: "/groups",
	Select: []string{"id", "displayName", "mail", "description", "groupTypes", "securityEnabled", "mailEnabled", "onPremisesSyncEnabled"},
	Table: []output.Col{
		{Header: "NAME", Field: "displayName"},
		{Header: "TYPE", Field: "_type"},
		{Header: "MAIL", Field: "mail"},
		{Header: "DESCRIPTION", Field: "description"},
	},
	Detail: fields(
		"id", "displayName", "description", "_type|type", "mail", "mailNickname", "_members|members",
		"_owners|owners", "visibility", "securityEnabled", "mailEnabled", "isAssignableToRole", "groupTypes",
		"membershipRule", "membershipRuleProcessingState", "onPremisesSyncEnabled", "onPremisesSamAccountName",
		"onPremisesLastSyncDateTime", "createdDateTime", "renewedDateTime", "expirationDateTime", "proxyAddresses",
	),
	SearchProps: []string{"displayName", "description", "mail"},
	FilterProps: []string{"displayName", "mail"},
	Compute:     computeGroupType,
}

var deviceKind = &Kind{
	Name: "device", Plural: "devices", Path: "/devices",
	Select: []string{"id", "deviceId", "displayName", "operatingSystem", "operatingSystemVersion", "trustType", "isCompliant", "isManaged", "accountEnabled", "approximateLastSignInDateTime"},
	Table: []output.Col{
		{Header: "NAME", Field: "displayName"},
		{Header: "OS", Field: "operatingSystem"},
		{Header: "VERSION", Field: "operatingSystemVersion"},
		{Header: "TRUST", Field: "trustType"},
		{Header: "COMPLIANT", Field: "isCompliant"},
		{Header: "ENABLED", Field: "accountEnabled"},
		{Header: "LAST SIGN-IN", Field: "approximateLastSignInDateTime"},
	},
	Detail: fields(
		"id", "deviceId", "displayName", "operatingSystem", "operatingSystemVersion", "trustType", "profileType",
		"manufacturer", "model", "isCompliant", "isManaged", "managementType", "deviceOwnership", "enrollmentType",
		"accountEnabled", "approximateLastSignInDateTime", "registrationDateTime", "onPremisesSyncEnabled",
		"onPremisesLastSyncDateTime", "physicalIds",
	),
	SearchProps: []string{"displayName"},
	FilterProps: []string{"displayName"},
}

var spKind = &Kind{
	Name: "sp", Plural: "sps", Path: "/servicePrincipals",
	Select: []string{"id", "appId", "displayName", "servicePrincipalType", "accountEnabled", "appOwnerOrganizationId", "signInAudience"},
	Table: []output.Col{
		{Header: "NAME", Field: "displayName"},
		{Header: "APP ID", Field: "appId"},
		{Header: "TYPE", Field: "servicePrincipalType"},
		{Header: "ENABLED", Field: "accountEnabled"},
	},
	Detail: fields(
		"id", "appId", "displayName", "appDisplayName", "description", "servicePrincipalType", "accountEnabled",
		"appRoleAssignmentRequired", "appOwnerOrganizationId", "signInAudience", "preferredSingleSignOnMode",
		"homepage", "loginUrl", "replyUrls", "servicePrincipalNames", "tags", "notes", "_owners|owners",
		"_secrets|secrets", "_certs|certificates",
	),
	SearchProps: []string{"displayName"},
	FilterProps: []string{"displayName"},
	Compute:     computeCredentials,
}

var appKind = &Kind{
	Name: "app", Plural: "apps", Path: "/applications",
	Select: []string{"id", "appId", "displayName", "signInAudience", "publisherDomain", "createdDateTime"},
	Table: []output.Col{
		{Header: "NAME", Field: "displayName"},
		{Header: "APP ID", Field: "appId"},
		{Header: "AUDIENCE", Field: "signInAudience"},
		{Header: "CREATED", Field: "createdDateTime"},
	},
	Detail: fields(
		"id", "appId", "displayName", "description", "signInAudience", "publisherDomain", "identifierUris",
		"web.redirectUris|web redirect URIs", "spa.redirectUris|SPA redirect URIs",
		"publicClient.redirectUris|public client redirect URIs", "isFallbackPublicClient", "_owners|owners",
		"_secrets|secrets", "_certs|certificates", "notes", "tags", "createdDateTime",
	),
	SearchProps: []string{"displayName"},
	FilterProps: []string{"displayName"},
	Compute:     computeCredentials,
}

var roleKind = &Kind{
	Name: "role", Plural: "roles", Path: "/directoryRoles",
	Select: []string{"id", "displayName", "description", "roleTemplateId"},
	Table: []output.Col{
		{Header: "NAME", Field: "displayName"},
		{Header: "DESCRIPTION", Field: "description"},
	},
	NoTop: true,
}

// memberCols are used for mixed directoryObject collections.
var memberSelect = []string{"id", "displayName", "userPrincipalName", "mail", "jobTitle", "appId", "groupTypes", "securityEnabled", "mailEnabled", "operatingSystem"}

var memberCols = []output.Col{
	{Header: "NAME", Field: "displayName"},
	{Header: "TYPE", Field: "_type"},
	{Header: "UPN / MAIL", Field: "_ident"},
	{Header: "TITLE", Field: "jobTitle"},
}

var kinds = map[string]*Kind{
	"user": userKind, "group": groupKind, "device": deviceKind, "sp": spKind, "app": appKind, "role": roleKind,
}

// fields builds detail fields from "path|label" specs.
func fields(specs ...string) []output.Field {
	out := make([]output.Field, len(specs))
	for i, s := range specs {
		path, label := s, s
		if j := strings.IndexByte(s, '|'); j >= 0 {
			path, label = s[:j], s[j+1:]
		}
		out[i] = output.Field{Label: label, Field: path}
	}
	return out
}

func detailSelect(k *Kind) []string {
	var sel []string
	seen := map[string]bool{}
	for _, f := range k.Detail {
		p := f.Field
		if strings.HasPrefix(p, "_") {
			continue
		}
		if j := strings.IndexByte(p, '.'); j >= 0 {
			p = p[:j]
		}
		if p == "manager" || seen[p] {
			continue
		}
		seen[p] = true
		sel = append(sel, p)
	}
	if k.Compute != nil {
		switch k.Name {
		case "group":
			sel = appendMissing(sel, "groupTypes", "securityEnabled", "mailEnabled")
		case "sp", "app":
			sel = appendMissing(sel, "passwordCredentials", "keyCredentials")
		}
	}
	return sel
}

func appendMissing(sel []string, add ...string) []string {
	for _, a := range add {
		found := false
		for _, s := range sel {
			if s == a {
				found = true
				break
			}
		}
		if !found {
			sel = append(sel, a)
		}
	}
	return sel
}

func hasString(v any, s string) bool {
	arr, _ := v.([]any)
	for _, e := range arr {
		if str, ok := e.(string); ok && strings.EqualFold(str, s) {
			return true
		}
	}
	return false
}

// groupType classifies a group the way the Entra admin center does.
func groupType(o map[string]any) string {
	sec, _ := o["securityEnabled"].(bool)
	mail, _ := o["mailEnabled"].(bool)
	var t string
	switch {
	case hasString(o["groupTypes"], "Unified"):
		t = "Microsoft 365"
	case sec && mail:
		t = "Mail security"
	case sec:
		t = "Security"
	case mail:
		t = "Distribution"
	default:
		t = "Other"
	}
	if hasString(o["groupTypes"], "DynamicMembership") {
		t += " (dynamic)"
	}
	if s, _ := o["onPremisesSyncEnabled"].(bool); s {
		t += " (synced)"
	}
	return t
}

func computeGroupType(o map[string]any) { o["_type"] = groupType(o) }

// computeCredentials summarizes secrets and certificates with expiry dates.
func computeCredentials(o map[string]any) {
	sum := func(key string) string {
		arr, _ := o[key].([]any)
		var parts []string
		for _, e := range arr {
			m, _ := e.(map[string]any)
			if m == nil {
				continue
			}
			name, _ := m["displayName"].(string)
			if name == "" {
				name, _ = m["keyId"].(string)
				if len(name) > 8 {
					name = name[:8]
				}
			}
			end := output.Format(m["endDateTime"], true)
			if len(end) >= 10 {
				end = end[:10]
			}
			parts = append(parts, name+" (expires "+end+")")
		}
		return strings.Join(parts, "; ")
	}
	o["_secrets"] = sum("passwordCredentials")
	o["_certs"] = sum("keyCredentials")
}

// odataType returns the short type of a directory object ("user", "group"...).
func odataType(o map[string]any) string {
	t, _ := o["@odata.type"].(string)
	return strings.TrimPrefix(t, "#microsoft.graph.")
}

// computeMember fills _type and _ident for mixed directoryObject rows.
func computeMember(o map[string]any) {
	t := odataType(o)
	switch t {
	case "group":
		o["_type"] = "group: " + groupType(o)
		o["_ident"] = o["mail"]
	case "user":
		o["_type"] = "user"
		o["_ident"] = o["userPrincipalName"]
	case "servicePrincipal":
		o["_type"] = "service principal"
		o["_ident"] = o["appId"]
	case "device":
		o["_type"] = "device"
		o["_ident"] = o["operatingSystem"]
	case "directoryRole":
		o["_type"] = "directory role"
	case "administrativeUnit":
		o["_type"] = "administrative unit"
	default:
		o["_type"] = t
	}
}
