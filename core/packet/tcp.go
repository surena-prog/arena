// Package packet builds offline desynchronisation plans. It opens no sockets.
// Real use requires a privileged platform adapter with explicit loop prevention.
package packet

import (
	"encoding/binary"
	"errors"
)

var ErrUnsupported = errors.New("requires a complete unfragmented IPv4/IPv6 TCP data packet without IPv6 extension headers, SYN/FIN/RST/URG or TCP authentication")

// Checksum computes the RFC 1071 one's-complement checksum.
func Checksum(b []byte) uint16 {
	var sum uint32
	for len(b) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 65535) + (sum >> 16)
	}
	return ^uint16(sum)
}

type tcpView struct {
	ip, tcp int
	v6      bool
}

func parse(b []byte) (tcpView, error) {
	var v tcpView
	if len(b) < 40 {
		return v, ErrUnsupported
	}
	switch b[0] >> 4 {
	case 4:
		v.ip = int(b[0]&15) * 4
		if v.ip < 20 || v.ip+20 > len(b) || int(binary.BigEndian.Uint16(b[2:4])) != len(b) || b[9] != 6 || binary.BigEndian.Uint16(b[6:8])&0x3fff != 0 {
			return v, ErrUnsupported
		}
	case 6:
		v.ip = 40
		v.v6 = true
		if len(b) < 60 || int(binary.BigEndian.Uint16(b[4:6]))+40 != len(b) || b[6] != 6 {
			return v, ErrUnsupported
		}
	default:
		return v, ErrUnsupported
	}
	v.tcp = int(b[v.ip+12]>>4) * 4
	if v.tcp < 20 || v.ip+v.tcp >= len(b) || b[v.ip+13]&0x27 != 0 {
		return v, ErrUnsupported
	}
	// MD5/AO cover payload and cannot be retained after splitting.
	for p := v.ip + 20; p < v.ip+v.tcp; {
		kind := b[p]
		if kind == 0 {
			break
		}
		if kind == 1 {
			p++
			continue
		}
		if p+2 > v.ip+v.tcp || b[p+1] < 2 || p+int(b[p+1]) > v.ip+v.tcp || kind == 19 || kind == 29 {
			return v, ErrUnsupported
		}
		p += int(b[p+1])
	}
	return v, nil
}

func fix(b []byte, v tcpView) {
	tcp := b[v.ip:]
	if v.v6 {
		binary.BigEndian.PutUint16(b[4:6], uint16(len(b)-40))
	} else {
		binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
		b[10] = 0
		b[11] = 0
		binary.BigEndian.PutUint16(b[10:12], Checksum(b[:v.ip]))
	}
	tcp[16] = 0
	tcp[17] = 0
	pseudo := make([]byte, 0, 40+len(tcp))
	if v.v6 {
		pseudo = append(pseudo, b[8:40]...)
		var suffix [8]byte
		binary.BigEndian.PutUint32(suffix[:4], uint32(len(tcp)))
		suffix[7] = 6
		pseudo = append(pseudo, suffix[:]...)
	} else {
		pseudo = append(pseudo, b[12:20]...)
		pseudo = append(pseudo, 0, 6, byte(len(tcp)>>8), byte(len(tcp)))
	}
	pseudo = append(pseudo, tcp...)
	binary.BigEndian.PutUint16(tcp[16:18], Checksum(pseudo))
}

// Split divides real TCP payload at cut, updates sequence numbers/checksums and
// keeps PSH only on the final segment. It never modifies input. Reverse the
// returned order only in an adapter that actually injects raw TCP segments;
// reversing ordinary stream writes would corrupt application data.
func Split(b []byte, cut int) ([][]byte, error) {
	v, err := parse(b)
	if err != nil {
		return nil, err
	}
	start := v.ip + v.tcp
	n := len(b) - start
	if cut <= 0 || cut >= n {
		return nil, errors.New("cut outside TCP payload")
	}
	first := append([]byte(nil), b[:start+cut]...)
	second := append([]byte(nil), b[:start]...)
	second = append(second, b[start+cut:]...)
	first[v.ip+13] &= ^byte(8)
	seq := binary.BigEndian.Uint32(b[v.ip+4 : v.ip+8])
	binary.BigEndian.PutUint32(second[v.ip+4:v.ip+8], seq+uint32(cut))
	if !v.v6 {
		id := binary.BigEndian.Uint16(b[4:6])
		binary.BigEndian.PutUint16(second[4:6], id+1)
	}
	fix(first, v)
	fix(second, v)
	return [][]byte{first, second}, nil
}

// Decoy uses BOTH a low TTL/hop limit and a deliberately invalid TCP checksum.
// Low TTL alone is not a safety mechanism. Checksum offload must be disabled or
// bypassed by the adapter so the OS/NIC cannot repair the invalid checksum.
// It is not safe to send this through an ordinary TCP stream.
func Decoy(template, payload []byte, ttl byte) ([]byte, error) {
	v, err := parse(template)
	if err != nil {
		return nil, err
	}
	if ttl == 0 || len(payload) == 0 || len(payload) > 16384 {
		return nil, errors.New("invalid decoy bounds")
	}
	b := append([]byte(nil), template[:v.ip+v.tcp]...)
	b = append(b, payload...)
	if v.v6 {
		b[7] = ttl
	} else {
		b[8] = ttl
	}
	fix(b, v)
	cs := binary.BigEndian.Uint16(b[v.ip+16 : v.ip+18])
	binary.BigEndian.PutUint16(b[v.ip+16:v.ip+18], cs^0x0100)
	return b, nil
}
