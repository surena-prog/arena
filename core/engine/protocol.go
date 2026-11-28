// Package engine parses and transforms bounded first-flight application data.
// It does not implement TCP sequence numbers or a packet interception driver.
package engine

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"strconv"
	"strings"
)

const MaxFirstFlight = 65535

var (
	ErrNeedMore    = errors.New("incomplete first flight")
	ErrMalformed   = errors.New("malformed first flight")
	ErrUnsupported = errors.New("unsupported transformation")
)

// Info offsets refer to the original bytes, with End exclusive. A missing
// marker is represented by HostStart/HostEnd/HeaderStart equal to -1.
type Info struct {
	Protocol                        string
	Host                            string
	HostStart, HostEnd, HeaderStart int
	RecordEnd                       int
}

func emptyInfo(proto string) Info {
	return Info{Protocol: proto, HostStart: -1, HostEnd: -1, HeaderStart: -1}
}
func u16(b []byte) int { return int(binary.BigEndian.Uint16(b)) }

// Inspect supports a ClientHello contained in one TLS record and HTTP/1.x
// requests. Multi-record ClientHellos, ECH inner names and QUIC are not decoded.
// It never retains or mutates b.
func Inspect(b []byte) (Info, error) {
	if len(b) == 0 {
		return emptyInfo("other"), ErrNeedMore
	}
	if len(b) > MaxFirstFlight {
		return emptyInfo("other"), ErrMalformed
	}
	if b[0] == 22 {
		return inspectTLS(b)
	}
	methods := []string{"GET ", "HEAD ", "POST ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE "}
	for _, m := range methods {
		if len(b) < len(m) && bytes.HasPrefix([]byte(m), b) {
			return emptyInfo("http"), ErrNeedMore
		}
		if bytes.HasPrefix(b, []byte(m)) {
			return inspectHTTP(b)
		}
	}
	return emptyInfo("other"), nil
}

func inspectTLS(b []byte) (Info, error) {
	info := emptyInfo("tls")
	if len(b) < 5 {
		return info, ErrNeedMore
	}
	if b[1] != 3 || b[2] > 3 {
		return info, ErrMalformed
	}
	n := u16(b[3:5])
	if n == 0 || n > 16384 {
		return info, ErrMalformed
	}
	end := 5 + n
	if len(b) < end {
		return info, ErrNeedMore
	}
	info.RecordEnd = end
	if n < 4 || b[5] != 1 {
		return info, ErrUnsupported
	}
	hs := int(b[6])<<16 | int(b[7])<<8 | int(b[8])
	if hs+4 > n {
		return info, ErrUnsupported
	} // fragmented handshake
	if hs+4 != n {
		return info, ErrUnsupported
	} // extra handshake messages
	// Legacy version + random, then session ID, cipher suites, compression.
	p := 9
	if p+34 > end {
		return info, ErrMalformed
	}
	p += 34
	if p >= end {
		return info, ErrMalformed
	}
	sid := int(b[p])
	p++
	if sid > 32 || p+sid > end {
		return info, ErrMalformed
	}
	p += sid
	if p+2 > end {
		return info, ErrMalformed
	}
	cs := u16(b[p : p+2])
	p += 2
	if cs == 0 || cs%2 != 0 || p+cs > end {
		return info, ErrMalformed
	}
	p += cs
	if p >= end {
		return info, ErrMalformed
	}
	cm := int(b[p])
	p++
	if cm == 0 || p+cm > end {
		return info, ErrMalformed
	}
	p += cm
	if p == end {
		return info, nil
	} // ClientHello without extensions
	if p+2 > end {
		return info, ErrMalformed
	}
	ex := u16(b[p : p+2])
	p += 2
	if p+ex != end {
		return info, ErrMalformed
	}
	seen := map[int]bool{}
	for p < end {
		if p+4 > end {
			return info, ErrMalformed
		}
		typ, sz := u16(b[p:p+2]), u16(b[p+2:p+4])
		p += 4
		if seen[typ] || p+sz > end {
			return info, ErrMalformed
		}
		seen[typ] = true
		if typ == 0 {
			e := p + sz
			if p+2 > e || u16(b[p:p+2]) != sz-2 {
				return info, ErrMalformed
			}
			q := p + 2
			if q == e {
				return info, ErrMalformed
			}
			for q < e {
				if q+3 > e {
					return info, ErrMalformed
				}
				kind, ln := b[q], u16(b[q+1:q+3])
				q += 3
				if ln == 0 || q+ln > e {
					return info, ErrMalformed
				}
				if kind == 0 {
					if info.HostStart >= 0 || !validName(b[q:q+ln]) {
						return info, ErrMalformed
					}
					info.HostStart = q
					info.HostEnd = q + ln
					info.Host = strings.ToLower(string(b[q : q+ln]))
				}
				q += ln
			}
		}
		p += sz
	}
	return info, nil
}

func validName(b []byte) bool {
	if len(b) == 0 || len(b) > 253 {
		return false
	}
	for _, c := range b {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func inspectHTTP(b []byte) (Info, error) {
	info := emptyInfo("http")
	end := bytes.Index(b, []byte("\r\n\r\n"))
	if end < 0 {
		return info, ErrNeedMore
	}
	line := bytes.Index(b[:end+2], []byte("\r\n"))
	if line < 0 {
		return info, ErrMalformed
	}
	parts := bytes.Split(b[:line], []byte(" "))
	if len(parts) != 3 || len(parts[1]) == 0 || !(bytes.Equal(parts[2], []byte("HTTP/1.1")) || bytes.Equal(parts[2], []byte("HTTP/1.0"))) {
		return info, ErrMalformed
	}
	for p := line + 2; p < end; {
		n := bytes.Index(b[p:end+2], []byte("\r\n"))
		if n < 0 {
			return info, ErrMalformed
		}
		e := p + n
		colon := bytes.IndexByte(b[p:e], ':')
		if colon <= 0 || b[p] == ' ' || b[p] == '\t' {
			return info, ErrMalformed
		}
		if bytes.EqualFold(b[p:p+colon], []byte("host")) {
			if info.HostStart >= 0 {
				return info, ErrMalformed
			}
			start, stop := p+colon+1, e
			for start < stop && (b[start] == ' ' || b[start] == '\t') {
				start++
			}
			for stop > start && (b[stop-1] == ' ' || b[stop-1] == '\t') {
				stop--
			}
			if start == stop {
				return info, ErrMalformed
			}
			raw := string(b[start:stop])
			host := raw
			if strings.Contains(raw, ":") {
				var port string
				var err error
				host, port, err = net.SplitHostPort(raw)
				if err != nil {
					return info, ErrMalformed
				}
				num, err := strconv.Atoi(port)
				if err != nil || num < 1 || num > 65535 {
					return info, ErrMalformed
				}
			}
			if net.ParseIP(host) == nil && !validName([]byte(host)) {
				return info, ErrMalformed
			}
			info.Host = normalize(host)
			info.HostStart = start
			info.HostEnd = stop
			info.HeaderStart = p
		}
		p = e + 2
	}
	return info, nil
}

func normalize(s string) string { return strings.TrimSuffix(strings.ToLower(s), ".") }
