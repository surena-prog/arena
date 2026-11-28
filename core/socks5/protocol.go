// Package socks5 implements bounded RFC 1928 TCP CONNECT and RFC 1929
// username/password negotiation. It intentionally does not implement BIND/UDP.
// Credentials are cleartext on the wire: use only trusted local transports.
package socks5

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

var ErrProtocol = errors.New("invalid SOCKS5 message")
var ErrAuth = errors.New("SOCKS5 authentication failed")

type Credentials struct{ Username, Password string }

func (c Credentials) Enabled() bool { return c.Username != "" || c.Password != "" }
func (c Credentials) Validate() error {
	if c.Enabled() && (len(c.Username) == 0 || len(c.Username) > 255 || len(c.Password) == 0 || len(c.Password) > 255) {
		return errors.New("SOCKS5 username and password must both contain 1..255 bytes")
	}
	return nil
}

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if n < 0 || n > len(b) {
			return io.ErrShortWrite
		}
		b = b[n:]
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

// Request authenticates and reads exactly one CONNECT request, without
// over-reading pipelined application data. Caller must set a deadline and send
// Reply only after a successful dial. Rejections send the appropriate wire reply.
func Request(c io.ReadWriter, auth Credentials) (string, error) {
	if err := auth.Validate(); err != nil {
		return "", err
	}
	var h [2]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return "", err
	}
	if h[0] != 5 || h[1] == 0 {
		return "", ErrProtocol
	}
	methods := make([]byte, int(h[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return "", err
	}
	method := byte(0)
	if auth.Enabled() {
		method = 2
	}
	found := false
	for _, m := range methods {
		if m == method {
			found = true
		}
	}
	if !found {
		_ = writeAll(c, []byte{5, 255})
		return "", ErrAuth
	}
	if err := writeAll(c, []byte{5, method}); err != nil {
		return "", err
	}
	if method == 2 {
		if err := authenticate(c, auth); err != nil {
			return "", err
		}
	}
	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil {
		return "", err
	}
	if req[0] != 5 || req[2] != 0 {
		_ = Reply(c, 1, nil)
		return "", ErrProtocol
	}
	if req[1] != 1 {
		_ = Reply(c, 7, nil)
		return "", errors.New("SOCKS5 supports CONNECT only")
	}
	address, err := readAddress(c, req[3], false)
	if err != nil {
		_ = Reply(c, 8, nil)
		return "", err
	}
	return address, nil
}

func authenticate(c io.ReadWriter, auth Credentials) error {
	var h [2]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return err
	}
	if h[0] != 1 || h[1] == 0 {
		_ = writeAll(c, []byte{1, 1})
		return ErrAuth
	}
	user := make([]byte, int(h[1]))
	if _, err := io.ReadFull(c, user); err != nil {
		return err
	}
	var n [1]byte
	if _, err := io.ReadFull(c, n[:]); err != nil {
		return err
	}
	pass := make([]byte, int(n[0]))
	if _, err := io.ReadFull(c, pass); err != nil {
		return err
	}
	// Fixed-size comparisons avoid revealing which credential was incorrect.
	u, p := sha256.Sum256(user), sha256.Sum256(pass)
	wantU, wantP := sha256.Sum256([]byte(auth.Username)), sha256.Sum256([]byte(auth.Password))
	ok := subtle.ConstantTimeCompare(u[:], wantU[:]) & subtle.ConstantTimeCompare(p[:], wantP[:])
	if ok != 1 || len(pass) == 0 {
		_ = writeAll(c, []byte{1, 1})
		return ErrAuth
	}
	return writeAll(c, []byte{1, 0})
}

func readAddress(r io.Reader, typ byte, allowZero bool) (string, error) {
	var host string
	switch typ {
	case 1, 4:
		n := 4
		if typ == 4 {
			n = 16
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		ip, ok := netip.AddrFromSlice(b)
		if !ok {
			return "", ErrProtocol
		}
		host = ip.String()
	case 3:
		var n [1]byte
		if _, err := io.ReadFull(r, n[:]); err != nil {
			return "", err
		}
		if n[0] == 0 {
			return "", ErrProtocol
		}
		b := make([]byte, int(n[0]))
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		host = string(b)
		if !validHost(host) {
			return "", ErrProtocol
		}
	default:
		return "", ErrProtocol
	}
	var port [2]byte
	if _, err := io.ReadFull(r, port[:]); err != nil {
		return "", err
	}
	n := int(binary.BigEndian.Uint16(port[:]))
	if n == 0 && !allowZero {
		return "", ErrProtocol
	}
	return net.JoinHostPort(host, strconv.Itoa(n)), nil
}

func validHost(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range []byte(label) {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

func encodeAddress(address string) ([]byte, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, ErrProtocol
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return nil, ErrProtocol
	}
	var b []byte
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" {
			return nil, ErrProtocol
		}
		ip = ip.Unmap()
		if ip.Is4() {
			b = append(b, 1)
		} else {
			b = append(b, 4)
		}
		b = append(b, ip.AsSlice()...)
	} else {
		if !validHost(host) {
			return nil, ErrProtocol
		}
		b = append(b, 3, byte(len(host)))
		b = append(b, host...)
	}
	b = append(b, byte(n>>8), byte(n))
	return b, nil
}

// Reply sends an RFC 1928 reply. Unknown bound addresses use 0.0.0.0:0.
func Reply(w io.Writer, code byte, bound net.Addr) error {
	addr := []byte{1, 0, 0, 0, 0, 0, 0}
	if tcp, ok := bound.(*net.TCPAddr); ok && tcp.Port > 0 {
		if b, err := encodeAddress(tcp.String()); err == nil {
			addr = b
		}
	}
	return writeAll(w, append([]byte{5, code, 0}, addr...))
}

// ReplyError reveals only the reply code, never credentials or target addresses.
type ReplyError byte

func (e ReplyError) Error() string { return fmt.Sprintf("SOCKS5 CONNECT rejected (code %d)", byte(e)) }
