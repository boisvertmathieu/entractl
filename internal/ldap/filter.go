package ldap

import (
	"encoding/hex"
	"fmt"
	"strings"
)

// FilterOp is the kind of an LDAP search filter node (RFC 4511 section 4.5.1).
type FilterOp int

// Filter operations.
const (
	OpAnd FilterOp = iota
	OpOr
	OpNot
	OpEqual
	OpSubstrings
	OpGreaterOrEqual
	OpLessOrEqual
	OpPresent
	OpApprox
	OpExtensible
)

// Filter is a parsed LDAP search filter.
type Filter struct {
	Op       FilterOp
	Children []*Filter // And, Or, Not
	Attr     string
	Value    string // unescaped assertion value
	// Substrings: Initial and Final are empty when absent.
	Initial string
	Any     []string
	Final   string
	// Extensible match.
	Rule    string
	DNAttrs bool
}

// MatchingRuleInChain is the Active Directory matching rule that walks nested
// group memberships (LDAP_MATCHING_RULE_IN_CHAIN).
const MatchingRuleInChain = "1.2.840.113556.1.4.1941"

// EscapeFilter escapes a value for use inside a filter (RFC 4515).
func EscapeFilter(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '\\', '*', '(', ')', 0:
			fmt.Fprintf(&b, "\\%02x", c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// EscapeBytes escapes every byte, for binary values such as objectGUID.
func EscapeBytes(v []byte) string {
	var b strings.Builder
	for _, c := range v {
		fmt.Fprintf(&b, "\\%02x", c)
	}
	return b.String()
}

// ParseFilter parses an RFC 4515 string filter. A filter without enclosing
// parentheses ("cn=x") is accepted.
func ParseFilter(s string) (*Filter, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("empty LDAP filter")
	}
	if s[0] != '(' {
		s = "(" + s + ")"
	}
	p := &filterParser{s: s}
	f, err := p.filter()
	if err != nil {
		return nil, fmt.Errorf("invalid LDAP filter %q: %w", s, err)
	}
	if p.pos != len(p.s) {
		return nil, fmt.Errorf("invalid LDAP filter %q: unexpected %q at position %d", s, p.s[p.pos:], p.pos)
	}
	return f, nil
}

type filterParser struct {
	s   string
	pos int
}

func (p *filterParser) filter() (*Filter, error) {
	if p.pos >= len(p.s) || p.s[p.pos] != '(' {
		return nil, fmt.Errorf("expected '(' at position %d", p.pos)
	}
	p.pos++
	if p.pos >= len(p.s) {
		return nil, fmt.Errorf("unexpected end")
	}
	var f *Filter
	var err error
	switch p.s[p.pos] {
	case '&', '|':
		op := OpAnd
		if p.s[p.pos] == '|' {
			op = OpOr
		}
		p.pos++
		f = &Filter{Op: op}
		for p.pos < len(p.s) && p.s[p.pos] == '(' {
			c, err := p.filter()
			if err != nil {
				return nil, err
			}
			f.Children = append(f.Children, c)
		}
	case '!':
		p.pos++
		c, err := p.filter()
		if err != nil {
			return nil, err
		}
		f = &Filter{Op: OpNot, Children: []*Filter{c}}
	default:
		f, err = p.item()
		if err != nil {
			return nil, err
		}
	}
	if p.pos >= len(p.s) || p.s[p.pos] != ')' {
		return nil, fmt.Errorf("expected ')' at position %d", p.pos)
	}
	p.pos++
	return f, nil
}

func (p *filterParser) item() (*Filter, error) {
	end := strings.IndexByte(p.s[p.pos:], ')')
	if end < 0 {
		return nil, fmt.Errorf("missing ')'")
	}
	item := p.s[p.pos : p.pos+end]
	eq := strings.IndexByte(item, '=')
	if eq <= 0 {
		return nil, fmt.Errorf("missing '=' in %q", item)
	}
	lhs, raw := item[:eq], item[eq+1:]
	f := &Filter{}
	switch {
	case strings.HasSuffix(lhs, "~"):
		f.Op, f.Attr = OpApprox, lhs[:len(lhs)-1]
	case strings.HasSuffix(lhs, ">"):
		f.Op, f.Attr = OpGreaterOrEqual, lhs[:len(lhs)-1]
	case strings.HasSuffix(lhs, "<"):
		f.Op, f.Attr = OpLessOrEqual, lhs[:len(lhs)-1]
	case strings.HasSuffix(lhs, ":"):
		f.Op = OpExtensible
		parts := strings.Split(lhs[:len(lhs)-1], ":")
		f.Attr = parts[0]
		for _, part := range parts[1:] {
			if strings.EqualFold(part, "dn") {
				f.DNAttrs = true
			} else if part != "" {
				f.Rule = part
			}
		}
		if f.Attr == "" && f.Rule == "" {
			return nil, fmt.Errorf("extensible match needs an attribute or a rule in %q", item)
		}
	default:
		f.Op, f.Attr = OpEqual, lhs
	}
	if f.Op != OpExtensible && !validAttr(f.Attr) {
		return nil, fmt.Errorf("invalid attribute %q", f.Attr)
	}
	if f.Op == OpEqual && raw == "*" {
		f.Op = OpPresent
		p.pos += end
		return f, nil
	}
	if f.Op == OpEqual && strings.Contains(raw, "*") {
		f.Op = OpSubstrings
		parts := strings.Split(raw, "*")
		var err error
		if f.Initial, err = unescapeValue(parts[0]); err != nil {
			return nil, err
		}
		if f.Final, err = unescapeValue(parts[len(parts)-1]); err != nil {
			return nil, err
		}
		for _, m := range parts[1 : len(parts)-1] {
			if m == "" {
				continue
			}
			v, err := unescapeValue(m)
			if err != nil {
				return nil, err
			}
			f.Any = append(f.Any, v)
		}
		p.pos += end
		return f, nil
	}
	v, err := unescapeValue(raw)
	if err != nil {
		return nil, err
	}
	f.Value = v
	p.pos += end
	return f, nil
}

func validAttr(a string) bool {
	if a == "" {
		return false
	}
	for _, c := range a {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == ';' || c == '_') {
			return false
		}
	}
	return true
}

func unescapeValue(s string) (string, error) {
	if !strings.Contains(s, `\`) {
		return s, nil
	}
	var b []byte
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b = append(b, s[i])
			continue
		}
		if i+2 >= len(s) {
			return "", fmt.Errorf("truncated escape in %q", s)
		}
		h, err := hex.DecodeString(s[i+1 : i+3])
		if err != nil {
			return "", fmt.Errorf("invalid escape %q (use \\XX hex)", s[i:i+3])
		}
		b = append(b, h[0])
		i += 2
	}
	return string(b), nil
}

// String renders the filter back to RFC 4515 text.
func (f *Filter) String() string {
	var b strings.Builder
	f.write(&b)
	return b.String()
}

func (f *Filter) write(b *strings.Builder) {
	b.WriteByte('(')
	switch f.Op {
	case OpAnd, OpOr, OpNot:
		b.WriteByte("&|!"[f.Op])
		for _, c := range f.Children {
			c.write(b)
		}
	case OpEqual:
		b.WriteString(f.Attr + "=" + EscapeFilter(f.Value))
	case OpApprox:
		b.WriteString(f.Attr + "~=" + EscapeFilter(f.Value))
	case OpGreaterOrEqual:
		b.WriteString(f.Attr + ">=" + EscapeFilter(f.Value))
	case OpLessOrEqual:
		b.WriteString(f.Attr + "<=" + EscapeFilter(f.Value))
	case OpPresent:
		b.WriteString(f.Attr + "=*")
	case OpSubstrings:
		b.WriteString(f.Attr + "=" + EscapeFilter(f.Initial) + "*")
		for _, a := range f.Any {
			b.WriteString(EscapeFilter(a) + "*")
		}
		b.WriteString(EscapeFilter(f.Final))
	case OpExtensible:
		b.WriteString(f.Attr)
		if f.DNAttrs {
			b.WriteString(":dn")
		}
		if f.Rule != "" {
			b.WriteString(":" + f.Rule)
		}
		b.WriteString(":=" + EscapeFilter(f.Value))
	}
	b.WriteByte(')')
}

// encode returns the BER encoding of the filter.
func (f *Filter) encode() []byte {
	switch f.Op {
	case OpAnd, OpOr:
		parts := make([][]byte, len(f.Children))
		for i, c := range f.Children {
			parts[i] = c.encode()
		}
		return seq(0xa0|byte(f.Op), parts...)
	case OpNot:
		return seq(0xa2, f.Children[0].encode())
	case OpEqual, OpGreaterOrEqual, OpLessOrEqual, OpApprox:
		tag := map[FilterOp]byte{OpEqual: 0xa3, OpGreaterOrEqual: 0xa5, OpLessOrEqual: 0xa6, OpApprox: 0xa8}[f.Op]
		return seq(tag, berStr(tagOctetString, f.Attr), berStr(tagOctetString, f.Value))
	case OpSubstrings:
		var subs [][]byte
		if f.Initial != "" {
			subs = append(subs, berStr(0x80, f.Initial))
		}
		for _, a := range f.Any {
			subs = append(subs, berStr(0x81, a))
		}
		if f.Final != "" {
			subs = append(subs, berStr(0x82, f.Final))
		}
		return seq(0xa4, berStr(tagOctetString, f.Attr), seq(tagSequence, subs...))
	case OpPresent:
		return berStr(0x87, f.Attr)
	case OpExtensible:
		var parts [][]byte
		if f.Rule != "" {
			parts = append(parts, berStr(0x81, f.Rule))
		}
		if f.Attr != "" {
			parts = append(parts, berStr(0x82, f.Attr))
		}
		parts = append(parts, berStr(0x83, f.Value))
		if f.DNAttrs {
			parts = append(parts, berBool(0x84, true))
		}
		return seq(0xa9, parts...)
	}
	return nil
}

// DecodeFilter decodes a BER-encoded filter (used by test servers).
func DecodeFilter(b []byte) (*Filter, error) {
	e, _, err := parseTLV(b)
	if err != nil {
		return nil, err
	}
	return decodeFilter(e)
}

func decodeFilter(e element) (*Filter, error) {
	switch e.tag {
	case 0xa0, 0xa1, 0xa2:
		kids, err := e.children()
		if err != nil {
			return nil, err
		}
		f := &Filter{Op: FilterOp(e.tag & 0x0f)}
		for _, k := range kids {
			c, err := decodeFilter(k)
			if err != nil {
				return nil, err
			}
			f.Children = append(f.Children, c)
		}
		if f.Op == OpNot && len(f.Children) != 1 {
			return nil, errBER
		}
		return f, nil
	case 0xa3, 0xa5, 0xa6, 0xa8:
		kids, err := e.children()
		if err != nil || len(kids) != 2 {
			return nil, errBER
		}
		op := map[byte]FilterOp{0xa3: OpEqual, 0xa5: OpGreaterOrEqual, 0xa6: OpLessOrEqual, 0xa8: OpApprox}[e.tag]
		return &Filter{Op: op, Attr: kids[0].str(), Value: kids[1].str()}, nil
	case 0xa4:
		kids, err := e.children()
		if err != nil || len(kids) != 2 {
			return nil, errBER
		}
		subs, err := kids[1].children()
		if err != nil {
			return nil, err
		}
		f := &Filter{Op: OpSubstrings, Attr: kids[0].str()}
		for _, s := range subs {
			switch s.tag {
			case 0x80:
				f.Initial = s.str()
			case 0x81:
				f.Any = append(f.Any, s.str())
			case 0x82:
				f.Final = s.str()
			}
		}
		return f, nil
	case 0x87:
		return &Filter{Op: OpPresent, Attr: e.str()}, nil
	case 0xa9:
		kids, err := e.children()
		if err != nil {
			return nil, err
		}
		f := &Filter{Op: OpExtensible}
		for _, k := range kids {
			switch k.tag {
			case 0x81:
				f.Rule = k.str()
			case 0x82:
				f.Attr = k.str()
			case 0x83:
				f.Value = k.str()
			case 0x84:
				f.DNAttrs = k.bool()
			}
		}
		return f, nil
	}
	return nil, fmt.Errorf("%w: unknown filter tag 0x%02x", errBER, e.tag)
}
