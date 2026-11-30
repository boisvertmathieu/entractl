package ldap

import (
	"bufio"
	"errors"
	"fmt"
	"io"
)

// Minimal BER (X.690) encoding and decoding for the subset used by LDAPv3
// (RFC 4511): single-byte tags, definite lengths.

const (
	tagBoolean     = 0x01
	tagInteger     = 0x02
	tagOctetString = 0x04
	tagEnumerated  = 0x0a
	tagSequence    = 0x30
	tagSet         = 0x31
)

const maxMessageSize = 64 << 20

// tlv encodes a tag, a definite length and the content.
func tlv(tag byte, content []byte) []byte {
	n := len(content)
	var hdr []byte
	switch {
	case n < 0x80:
		hdr = []byte{tag, byte(n)}
	case n < 0x100:
		hdr = []byte{tag, 0x81, byte(n)}
	case n < 0x10000:
		hdr = []byte{tag, 0x82, byte(n >> 8), byte(n)}
	case n < 0x1000000:
		hdr = []byte{tag, 0x83, byte(n >> 16), byte(n >> 8), byte(n)}
	default:
		hdr = []byte{tag, 0x84, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
	}
	return append(hdr, content...)
}

// seq encodes a constructed value from already encoded parts.
func seq(tag byte, parts ...[]byte) []byte {
	var n int
	for _, p := range parts {
		n += len(p)
	}
	content := make([]byte, 0, n)
	for _, p := range parts {
		content = append(content, p...)
	}
	return tlv(tag, content)
}

// berInt encodes a two's complement integer in the minimal number of bytes.
func berInt(tag byte, v int64) []byte {
	var b []byte
	for {
		b = append([]byte{byte(v)}, b...)
		v >>= 8
		if (v == 0 && b[0]&0x80 == 0) || (v == -1 && b[0]&0x80 != 0) {
			break
		}
	}
	return tlv(tag, b)
}

func berStr(tag byte, s string) []byte { return tlv(tag, []byte(s)) }

func berBool(tag byte, v bool) []byte {
	if v {
		return tlv(tag, []byte{0xff})
	}
	return tlv(tag, []byte{0x00})
}

// element is a decoded TLV.
type element struct {
	tag     byte
	content []byte
}

var errBER = errors.New("malformed BER data")

// parseTLV splits the first TLV off b.
func parseTLV(b []byte) (element, []byte, error) {
	if len(b) < 2 {
		return element{}, nil, errBER
	}
	tag := b[0]
	if tag&0x1f == 0x1f {
		return element{}, nil, fmt.Errorf("%w: multi-byte tags are not supported", errBER)
	}
	l := int(b[1])
	off := 2
	if l&0x80 != 0 {
		nb := l & 0x7f
		if nb == 0 || nb > 4 || len(b) < 2+nb {
			return element{}, nil, errBER
		}
		l = 0
		for _, c := range b[2 : 2+nb] {
			l = l<<8 | int(c)
		}
		off += nb
	}
	if l < 0 || len(b)-off < l {
		return element{}, nil, errBER
	}
	return element{tag: tag, content: b[off : off+l]}, b[off+l:], nil
}

// children decodes the content of a constructed element.
func (e element) children() ([]element, error) {
	var out []element
	rest := e.content
	for len(rest) > 0 {
		var c element
		var err error
		c, rest, err = parseTLV(rest)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

func (e element) int() (int64, error) {
	if len(e.content) == 0 || len(e.content) > 8 {
		return 0, errBER
	}
	v := int64(int8(e.content[0]))
	for _, c := range e.content[1:] {
		v = v<<8 | int64(c)
	}
	return v, nil
}

func (e element) str() string { return string(e.content) }

func (e element) bool() bool { return len(e.content) > 0 && e.content[0] != 0 }

// readMessage reads one complete TLV from r.
func readMessage(r *bufio.Reader) ([]byte, error) {
	hdr := make([]byte, 2, 6)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, err
	}
	l := int(hdr[1])
	if l&0x80 != 0 {
		nb := l & 0x7f
		if nb == 0 || nb > 4 {
			return nil, errBER
		}
		ext := make([]byte, nb)
		if _, err := io.ReadFull(r, ext); err != nil {
			return nil, err
		}
		hdr = append(hdr, ext...)
		l = 0
		for _, c := range ext {
			l = l<<8 | int(c)
		}
	}
	if l > maxMessageSize {
		return nil, fmt.Errorf("LDAP message too large (%d bytes)", l)
	}
	msg := make([]byte, len(hdr)+l)
	copy(msg, hdr)
	if _, err := io.ReadFull(r, msg[len(hdr):]); err != nil {
		return nil, err
	}
	return msg, nil
}
