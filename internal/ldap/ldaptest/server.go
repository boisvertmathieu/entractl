package ldaptest

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/boisvertmathieu/entractl/internal/ldap"
)

// Server is a fake LDAP server backed by a Directory. Its BER handling uses
// encoding/asn1, independently of the client's own encoder.
type Server struct {
	Dir   *Directory
	Addr  string
	Users map[string]string // bind name -> password
	CAPEM []byte            // certificate to trust for ldaps/starttls

	mode     string
	tls      *tls.Config
	ln       net.Listener
	mu       sync.Mutex
	searches []ldap.SearchRequest
	binds    []string
}

// NewServer starts a server on 127.0.0.1. mode is "none", "ldaps" or
// "starttls".
func NewServer(dir *Directory, mode string) (*Server, error) {
	s := &Server{Dir: dir, mode: mode, Users: map[string]string{
		"alovelace@corp.example.com": "secret",
		`CORP\alovelace`:             "secret",
	}}
	if mode != "none" {
		cert, caPEM, err := selfSigned()
		if err != nil {
			return nil, err
		}
		s.tls = &tls.Config{Certificates: []tls.Certificate{cert}}
		s.CAPEM = caPEM
	}
	var err error
	if mode == "ldaps" {
		s.ln, err = tls.Listen("tcp", "127.0.0.1:0", s.tls)
	} else {
		s.ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		return nil, err
	}
	s.Addr = s.ln.Addr().String()
	go s.serve()
	return s, nil
}

// Close stops the server.
func (s *Server) Close() error { return s.ln.Close() }

// Searches returns the searches received so far.
func (s *Server) Searches() []ldap.SearchRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]ldap.SearchRequest{}, s.searches...)
}

func (s *Server) serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(c)
	}
}

func readTLV(r *bufio.Reader) ([]byte, error) {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, err
	}
	n := int(hdr[1])
	if n&0x80 != 0 {
		ext := make([]byte, n&0x7f)
		if _, err := io.ReadFull(r, ext); err != nil {
			return nil, err
		}
		hdr = append(hdr, ext...)
		n = 0
		for _, c := range ext {
			n = n<<8 | int(c)
		}
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return append(hdr, body...), nil
}

func children(b []byte) ([]asn1.RawValue, error) {
	var out []asn1.RawValue
	for len(b) > 0 {
		var rv asn1.RawValue
		rest, err := asn1.Unmarshal(b, &rv)
		if err != nil {
			return nil, err
		}
		out = append(out, rv)
		b = rest
	}
	return out, nil
}

func raw(class, tag int, compound bool, content []byte) []byte {
	b, _ := asn1.Marshal(asn1.RawValue{Class: class, Tag: tag, IsCompound: compound, Bytes: content})
	return b
}

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func octet(s string) []byte { return raw(0, 4, false, []byte(s)) }

func integer(v int) []byte { b, _ := asn1.Marshal(v); return b }

func enum(v int) []byte {
	b := integer(v)
	b[0] = 0x0a
	return b
}

func intOf(rv asn1.RawValue) int {
	var v int
	_, _ = asn1.Unmarshal(rv.FullBytes, &v)
	if rv.Tag == 10 { // ENUMERATED: reuse INTEGER decoding
		b := append([]byte{}, rv.FullBytes...)
		b[0] = 0x02
		_, _ = asn1.Unmarshal(b, &v)
	}
	return v
}

func result(code int, msg string) []byte { return cat(enum(code), octet(""), octet(msg)) }

func (s *Server) handle(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	bound := ""
	send := func(id int, op []byte, ctrls ...[]byte) {
		parts := [][]byte{integer(id), op}
		if len(ctrls) > 0 {
			parts = append(parts, raw(2, 0, true, cat(ctrls...)))
		}
		_, _ = c.Write(raw(0, 16, true, cat(parts...)))
	}
	for {
		msg, err := readTLV(r)
		if err != nil {
			return
		}
		var outer asn1.RawValue
		if _, err := asn1.Unmarshal(msg, &outer); err != nil {
			return
		}
		kids, err := children(outer.Bytes)
		if err != nil || len(kids) < 2 {
			return
		}
		id := intOf(kids[0])
		op := kids[1]
		var ctrls []asn1.RawValue
		if len(kids) > 2 {
			ctrls, _ = children(kids[2].Bytes)
		}
		fields, _ := children(op.Bytes)
		switch op.Tag {
		case 0: // bind
			name, pw := string(fields[1].Bytes), string(fields[2].Bytes)
			s.mu.Lock()
			s.binds = append(s.binds, name)
			s.mu.Unlock()
			if want, ok := s.Users[name]; ok && want == pw {
				bound = name
				send(id, raw(1, 1, true, result(0, "")))
			} else {
				send(id, raw(1, 1, true, result(49, "80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 52e, v4563")))
			}
		case 2: // unbind
			return
		case 23: // extended
			oid := string(fields[0].Bytes)
			switch oid {
			case "1.3.6.1.4.1.1466.20037":
				if s.tls == nil || s.mode != "starttls" {
					send(id, raw(1, 24, true, result(2, "StartTLS not supported")))
					continue
				}
				send(id, raw(1, 24, true, result(0, "")))
				tc := tls.Server(c, s.tls)
				if err := tc.Handshake(); err != nil {
					return
				}
				c = tc
				r = bufio.NewReader(tc)
			case "1.3.6.1.4.1.4203.1.11.3":
				who := "u:CORP\\alovelace"
				if bound == "" {
					who = ""
				}
				send(id, raw(1, 24, true, cat(result(0, ""), raw(2, 11, false, []byte(who)))))
			default:
				send(id, raw(1, 24, true, result(2, "unsupported")))
			}
		case 3: // search
			req := ldap.SearchRequest{Base: string(fields[0].Bytes), Scope: ldap.Scope(intOf(fields[1]))}
			f, err := ldap.DecodeFilter(fields[6].FullBytes)
			if err != nil {
				send(id, raw(1, 5, true, result(2, err.Error())))
				continue
			}
			req.Filter = f.String()
			attrs, _ := children(fields[7].Bytes)
			for _, a := range attrs {
				req.Attrs = append(req.Attrs, string(a.Bytes))
			}
			s.mu.Lock()
			s.searches = append(s.searches, req)
			s.mu.Unlock()
			if bound == "" && req.Base != "" {
				send(id, raw(1, 5, true, result(1, "000004DC: LdapErr: DSID-0C090A5C, comment: In order to perform this operation a successful bind must be completed")))
				continue
			}
			res, err := s.Dir.Search(&req)
			if err != nil {
				code := 80
				var re *ldap.ResultError
				if errors.As(err, &re) {
					code = re.Code
				}
				send(id, raw(1, 5, true, result(code, err.Error())))
				continue
			}
			size, offset, paged := 0, 0, false
			for _, ctl := range ctrls {
				parts, _ := children(ctl.Bytes)
				if len(parts) >= 2 && string(parts[0].Bytes) == "1.2.840.113556.1.4.319" {
					var inner asn1.RawValue
					_, _ = asn1.Unmarshal(parts[len(parts)-1].Bytes, &inner)
					pv, _ := children(inner.Bytes)
					size = intOf(pv[0])
					offset, _ = strconv.Atoi(string(pv[1].Bytes))
					paged = true
				}
			}
			end := len(res)
			if paged && size > 0 && offset+size < end {
				end = offset + size
			}
			for _, e := range res[offset:end] {
				var attrsEnc []byte
				for k, vals := range e.Attrs {
					var vs []byte
					for _, v := range vals {
						vs = append(vs, octet(v)...)
					}
					attrsEnc = append(attrsEnc, raw(0, 16, true, cat(octet(k), raw(0, 17, true, vs)))...)
				}
				send(id, raw(1, 4, true, cat(octet(e.DN), raw(0, 16, true, attrsEnc))))
			}
			var done [][]byte
			if paged {
				cookie := ""
				if end < len(res) {
					cookie = strconv.Itoa(end)
				}
				val := raw(0, 16, true, cat(integer(0), octet(cookie)))
				done = append(done, raw(0, 16, true, cat(octet("1.2.840.113556.1.4.319"), raw(0, 4, false, val))))
			}
			send(id, raw(1, 5, true, result(0, "")), done...)
		}
	}
}

func selfSigned() (tls.Certificate, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	return cert, certPEM, err
}
