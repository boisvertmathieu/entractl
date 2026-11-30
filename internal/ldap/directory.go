// Package ldap queries on-premises Active Directory over LDAP, with no
// external dependencies and nothing from Azure: either natively (LDAPS or
// StartTLS with a simple bind) or, under WSL, through Windows PowerShell and
// ADSI, which signs in with the current Windows session (Kerberos), exactly
// like AD Explorer or the ActiveDirectory PowerShell module.
package ldap

import (
	"context"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Scope is the search scope.
type Scope int

// Search scopes.
const (
	ScopeBase Scope = iota
	ScopeOne
	ScopeSubtree
)

// ParseScope accepts base, one/onelevel and sub/subtree.
func ParseScope(s string) (Scope, error) {
	switch strings.ToLower(s) {
	case "base":
		return ScopeBase, nil
	case "one", "onelevel":
		return ScopeOne, nil
	case "", "sub", "subtree":
		return ScopeSubtree, nil
	}
	return 0, fmt.Errorf("invalid scope %q (base, one, sub)", s)
}

// SearchRequest describes a search.
type SearchRequest struct {
	Base   string
	Scope  Scope
	Filter string
	Attrs  []string // nil: all user attributes
	Limit  int      // 0: no limit (paged)
}

// Entry is a search result entry. Attribute names use the directory's
// canonical spelling (e.g. sAMAccountName).
type Entry struct {
	DN    string
	Attrs map[string][]string // values are raw bytes for binary attributes
}

// Get returns the values of an attribute (case-insensitive).
func (e *Entry) Get(name string) []string {
	if v, ok := e.Attrs[name]; ok {
		return v
	}
	for k, v := range e.Attrs {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return nil
}

// First returns the first value of an attribute, or "".
func (e *Entry) First(name string) string {
	if v := e.Get(name); len(v) > 0 {
		return v[0]
	}
	return ""
}

// Info describes the connection.
type Info struct {
	BaseDN string // defaultNamingContext
	Server string // DC host name
	User   string // bound identity, DOMAIN\user or UPN
	Auth   string // human description of the authentication
}

// Directory is an LDAP connection to Active Directory.
type Directory interface {
	Info(ctx context.Context) (*Info, error)
	// Search returns matching entries; more is true when Limit cut the results.
	Search(ctx context.Context, req *SearchRequest) (entries []*Entry, more bool, err error)
	Close() error
}

// ResultError is a non-success LDAP result.
type ResultError struct {
	Code    int
	Message string
}

var resultNames = map[int]string{
	1: "operationsError", 2: "protocolError", 3: "timeLimitExceeded", 4: "sizeLimitExceeded",
	7: "authMethodNotSupported", 8: "strongerAuthRequired", 10: "referral", 11: "adminLimitExceeded",
	12: "unavailableCriticalExtension", 13: "confidentialityRequired", 16: "noSuchAttribute",
	17: "undefinedAttributeType", 18: "inappropriateMatching", 32: "noSuchObject", 34: "invalidDNSyntax",
	48: "inappropriateAuthentication", 49: "invalidCredentials", 50: "insufficientAccessRights",
	51: "busy", 52: "unavailable", 53: "unwillingToPerform", 80: "other",
}

// AD returns a "data XXX" sub-code with invalidCredentials.
var adBindCodes = map[string]string{
	"525": "user not found", "52e": "wrong user name or password", "530": "logon not permitted at this time",
	"531": "logon not permitted from this workstation", "532": "password expired", "533": "account disabled",
	"701": "account expired", "773": "password must be changed", "775": "account locked out",
}

func (e *ResultError) Error() string {
	name := resultNames[e.Code]
	if name == "" {
		name = "result code " + strconv.Itoa(e.Code)
	}
	msg := strings.TrimRight(strings.TrimSpace(e.Message), "\x00")
	switch e.Code {
	case 49:
		if i := strings.Index(msg, "data "); i >= 0 && len(msg) >= i+8 {
			if d, ok := adBindCodes[strings.ToLower(msg[i+5:i+8])]; ok {
				return "LDAP bind failed: " + d + " (" + name + ")"
			}
		}
		return "LDAP bind failed: wrong user name or password (" + name + ")"
	case 8, 13:
		return "the domain controller requires a protected connection (" + name + "): use ldap_tls ldaps or starttls, or ldap_auth windows"
	}
	if msg != "" {
		return fmt.Sprintf("LDAP %s: %s", name, msg)
	}
	return "LDAP " + name
}

// IsNoSuchObject reports whether err is an LDAP noSuchObject result.
func IsNoSuchObject(err error) bool {
	re, ok := err.(*ResultError)
	return ok && re.Code == 32
}

// GUIDString formats a binary objectGUID the way Windows does.
func GUIDString(b []byte) string {
	if len(b) != 16 {
		return ""
	}
	return fmt.Sprintf("%08x-%04x-%04x-%x-%x",
		binary.LittleEndian.Uint32(b[0:4]), binary.LittleEndian.Uint16(b[4:6]), binary.LittleEndian.Uint16(b[6:8]), b[8:10], b[10:16])
}

// GUIDBytes parses a GUID string into the binary objectGUID layout.
func GUIDBytes(s string) ([]byte, bool) {
	s = strings.Trim(s, "{}")
	parts := strings.Split(s, "-")
	if len(parts) != 5 || len(parts[0]) != 8 || len(parts[1]) != 4 || len(parts[2]) != 4 || len(parts[3]) != 4 || len(parts[4]) != 12 {
		return nil, false
	}
	b := make([]byte, 16)
	a, err1 := strconv.ParseUint(parts[0], 16, 32)
	c, err2 := strconv.ParseUint(parts[1], 16, 16)
	d, err3 := strconv.ParseUint(parts[2], 16, 16)
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, false
	}
	binary.LittleEndian.PutUint32(b[0:4], uint32(a))
	binary.LittleEndian.PutUint16(b[4:6], uint16(c))
	binary.LittleEndian.PutUint16(b[6:8], uint16(d))
	tail := parts[3] + parts[4]
	for i := 0; i < 8; i++ {
		v, err := strconv.ParseUint(tail[2*i:2*i+2], 16, 8)
		if err != nil {
			return nil, false
		}
		b[8+i] = byte(v)
	}
	return b, true
}

// SIDString formats a binary security identifier (S-1-5-21-...).
func SIDString(b []byte) string {
	if len(b) < 8 || int(b[1])*4+8 != len(b) {
		return ""
	}
	var auth uint64
	for _, c := range b[2:8] {
		auth = auth<<8 | uint64(c)
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "S-%d-%d", b[0], auth)
	for i := 0; i < int(b[1]); i++ {
		fmt.Fprintf(&sb, "-%d", binary.LittleEndian.Uint32(b[8+4*i:]))
	}
	return sb.String()
}

// FileTime converts a Windows FILETIME (100 ns since 1601) to a time. Zero
// and the "never" sentinel return the zero time.
func FileTime(s string) (time.Time, bool) {
	v, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil {
		return time.Time{}, false
	}
	if v <= 0 || v == 0x7fffffffffffffff {
		return time.Time{}, true
	}
	const epochDiff = 116444736000000000 // 1601-01-01 to 1970-01-01, in 100 ns
	return time.Unix(0, (v-epochDiff)*100).UTC(), true
}

// GeneralizedTime parses an LDAP GeneralizedTime such as 20240131154500.0Z.
func GeneralizedTime(s string) (time.Time, bool) {
	for _, layout := range []string{"20060102150405.0Z", "20060102150405Z", "20060102150405.0Z0700", "20060102150405Z0700"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// FirstRDNValue returns the unescaped value of the first RDN of a DN:
// "CN=Tremblay\, Jean,OU=Staff,DC=corp" gives "Tremblay, Jean".
func FirstRDNValue(dn string) string {
	eq := strings.IndexByte(dn, '=')
	if eq < 0 {
		return dn
	}
	var b strings.Builder
	for i := eq + 1; i < len(dn); i++ {
		c := dn[i]
		if c == ',' || c == '+' {
			break
		}
		if c == '\\' && i+1 < len(dn) {
			if i+2 < len(dn) && isHex(dn[i+1]) && isHex(dn[i+2]) {
				v, _ := strconv.ParseUint(dn[i+1:i+3], 16, 8)
				b.WriteByte(byte(v))
				i += 2
				continue
			}
			i++
			b.WriteByte(dn[i])
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// DomainFromDN turns DC=corp,DC=contoso,DC=com into corp.contoso.com.
func DomainFromDN(dn string) string {
	var parts []string
	for _, rdn := range strings.Split(dn, ",") {
		rdn = strings.TrimSpace(rdn)
		if len(rdn) > 3 && strings.EqualFold(rdn[:3], "dc=") {
			parts = append(parts, rdn[3:])
		}
	}
	return strings.Join(parts, ".")
}
