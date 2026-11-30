package ldap

import (
	"encoding/base64"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// knownAttrs lists common Active Directory attributes with their canonical
// spelling. ADSI returns lower-case names; this restores the usual case.
var knownAttrs = []string{
	"accountExpires", "adminCount", "badPasswordTime", "badPwdCount", "c", "cn", "co", "company", "countryCode",
	"department", "description", "directReports", "displayName", "distinguishedName", "division", "dNSHostName",
	"employeeID", "employeeNumber", "employeeType", "extensionAttribute1", "facsimileTelephoneNumber", "givenName",
	"groupType", "homeDirectory", "homeDrive", "homePhone", "info", "initials", "ipPhone", "l", "lastLogoff",
	"lastLogon", "lastLogonTimestamp", "location", "lockoutTime", "logonCount", "mail", "mailNickname", "managedBy",
	"managedObjects", "manager", "member", "memberOf", "middleName", "mobile", "msDS-User-Account-Control-Computed",
	"msDS-UserPasswordExpiryTimeComputed", "msExchCoManagedByLink", "name", "objectCategory", "objectClass",
	"objectGUID", "objectSid", "operatingSystem", "operatingSystemServicePack", "operatingSystemVersion", "otherMailbox",
	"otherMobile", "otherTelephone", "pager", "physicalDeliveryOfficeName", "postalCode", "postOfficeBox",
	"primaryGroupID", "profilePath", "proxyAddresses", "pwdLastSet", "sAMAccountName", "sAMAccountType",
	"scriptPath", "servicePrincipalName", "sIDHistory", "sn", "st", "streetAddress", "telephoneNumber",
	"thumbnailPhoto", "title", "uSNChanged", "uSNCreated", "userAccountControl", "userPrincipalName",
	"userWorkstations", "whenChanged", "whenCreated", "wWWHomePage",
}

var knownByLower = func() map[string]string {
	m := make(map[string]string, len(knownAttrs))
	for _, a := range knownAttrs {
		m[strings.ToLower(a)] = a
	}
	return m
}()

// CanonicalAttr returns the canonical spelling of name, preferring the
// spelling the caller requested.
func CanonicalAttr(name string, requested map[string]string) string {
	low := strings.ToLower(name)
	if v, ok := requested[low]; ok && v != "*" {
		return v
	}
	if v, ok := knownByLower[low]; ok {
		return v
	}
	return name
}

var (
	multiValued = set("member", "memberOf", "proxyAddresses", "objectClass", "otherTelephone", "otherMobile",
		"otherMailbox", "servicePrincipalName", "directReports", "sIDHistory", "msExchCoManagedByLink", "managedObjects",
		"url", "dSCorePropagationData", "showInAddressBook", "altSecurityIdentities", "userCertificate",
		"msDS-AllowedToDelegateTo")
	fileTimeAttrs = set("accountExpires", "badPasswordTime", "lastLogoff", "lastLogon", "lastLogonTimestamp",
		"lockoutTime", "pwdLastSet", "msDS-UserPasswordExpiryTimeComputed")
	intAttrs = set("userAccountControl", "groupType", "primaryGroupID", "logonCount", "badPwdCount", "sAMAccountType",
		"adminCount", "countryCode", "msDS-User-Account-Control-Computed", "uSNChanged", "uSNCreated")
	sidAttrs = set("objectSid", "sIDHistory")
)

func set(names ...string) map[string]bool {
	m := map[string]bool{}
	for _, n := range names {
		m[strings.ToLower(n)] = true
	}
	return m
}

// convertValue turns a raw attribute value into a JSON-friendly value.
func convertValue(name, v string) any {
	low := strings.ToLower(name)
	switch {
	case low == "objectguid":
		if g := GUIDString([]byte(v)); g != "" {
			return g
		}
	case sidAttrs[low]:
		if s := SIDString([]byte(v)); s != "" {
			return s
		}
	case fileTimeAttrs[low]:
		if t, ok := FileTime(v); ok {
			if t.IsZero() {
				return nil
			}
			return t.Format(time.RFC3339)
		}
	case intAttrs[low]:
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			return n
		}
	}
	if len(v) >= 15 && v[0] >= '1' && v[0] <= '2' && (strings.HasSuffix(v, "Z") || strings.Contains(v, ".0")) {
		if t, ok := GeneralizedTime(v); ok {
			return t.Format(time.RFC3339)
		}
	}
	if !utf8.ValidString(v) {
		return base64.StdEncoding.EncodeToString([]byte(v))
	}
	return v
}

// Object converts an entry into a map suitable for table and JSON output.
// Single-valued attributes become scalars and multi-valued ones arrays.
// Derived fields are added: objectType, enabled (users and computers) and
// groupCategory/groupScope (groups), named as in Get-ADUser/Get-ADGroup.
func (e *Entry) Object() map[string]any {
	o := map[string]any{}
	for name, vals := range e.Attrs {
		if strings.HasPrefix(strings.ToLower(name), "member;range=") {
			name = "member"
		}
		if len(vals) == 1 && !multiValued[strings.ToLower(name)] {
			o[name] = convertValue(name, vals[0])
			continue
		}
		arr := make([]any, len(vals))
		for i, v := range vals {
			arr[i] = convertValue(name, v)
		}
		o[name] = arr
	}
	if e.DN != "" {
		o["distinguishedName"] = e.DN
	}
	if t := ObjectType(e.Get("objectClass")); t != "" {
		o["objectType"] = t
	}
	if uac := e.First("userAccountControl"); uac != "" {
		if n, err := strconv.ParseInt(uac, 10, 64); err == nil {
			o["enabled"] = n&0x2 == 0
			if c := e.First("msDS-User-Account-Control-Computed"); c != "" {
				if m, err := strconv.ParseInt(c, 10, 64); err == nil {
					o["lockedOut"] = m&0x10 != 0
					o["passwordExpired"] = m&0x800000 != 0
				}
			}
		}
	}
	if gt := e.First("groupType"); gt != "" {
		if n, err := strconv.ParseInt(gt, 10, 64); err == nil {
			cat, scope := GroupKind(n)
			o["groupCategory"], o["groupScope"] = cat, scope
		}
	}
	return o
}

// ObjectType returns the most specific structural class among common ones.
func ObjectType(classes []string) string {
	order := []string{"computer", "msDS-GroupManagedServiceAccount", "msDS-ManagedServiceAccount", "inetOrgPerson",
		"user", "group", "contact", "foreignSecurityPrincipal", "organizationalUnit", "container", "domainDNS"}
	for _, want := range order {
		for _, c := range classes {
			if strings.EqualFold(c, want) {
				return want
			}
		}
	}
	if len(classes) > 0 {
		return classes[len(classes)-1]
	}
	return ""
}

// GroupKind decodes groupType into category (Security, Distribution) and
// scope (Global, DomainLocal, Universal), as Get-ADGroup shows them.
func GroupKind(groupType int64) (category, scope string) {
	category = "Distribution"
	if groupType&0x80000000 != 0 {
		category = "Security"
	}
	switch {
	case groupType&0x2 != 0:
		scope = "Global"
	case groupType&0x4 != 0:
		scope = "DomainLocal"
	case groupType&0x8 != 0:
		scope = "Universal"
	}
	if groupType&0x1 != 0 {
		scope = "BuiltinLocal"
	}
	return category, scope
}
