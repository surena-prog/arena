package engine

import (
	"encoding/binary"
	"fmt"
	"io"

	"dpi-core/core"
)

// Plan owns its buffers; no slice aliases the caller's input. Parts are ordered
// stream writes, NOT a guarantee of on-wire TCP segment boundaries.
type Plan struct{ Parts [][]byte }

// Transform applies one stream profile atomically. Missing named markers
// pass unchanged. Errors return no partial plan; callers decide fail-open vs
// fail-closed before writing anything to the upstream.
func Transform(b []byte, p core.Profile) (Plan, error) {
	if err := p.Validate(); err != nil {
		return Plan{}, err
	}
	info, err := Inspect(b)
	if err != nil {
		return Plan{}, err
	}
	data := append([]byte(nil), b...)
	if info.Protocol == "http" && info.HostStart >= 0 {
		if p.Obfs.HostCase {
			copy(data[info.HeaderStart:info.HeaderStart+4], "hOsT")
		}
		if p.Obfs.DomCase {
			upper := true
			for i := info.HostStart; i < info.HostEnd; i++ {
				c := data[i]
				if c >= 'A' && c <= 'Z' {
					c += 'a' - 'A'
				}
				if c >= 'a' && c <= 'z' {
					if upper {
						c -= 'a' - 'A'
					}
					upper = !upper
					data[i] = c
				}
			}
		}
	}
	if !p.Fragment.Enable {
		return Plan{Parts: [][]byte{data}}, nil
	}
	pos := 0
	switch p.Fragment.Pos {
	case "abs":
		pos = p.Fragment.Offset
	case "sni", "sni_mid", "sni_end":
		if info.HostStart < 0 {
			return Plan{Parts: [][]byte{data}}, nil
		}
		pos = info.HostStart
		if p.Fragment.Pos == "sni_mid" {
			pos += (info.HostEnd - info.HostStart) / 2
		}
		if p.Fragment.Pos == "sni_end" {
			pos = info.HostEnd
		}
		pos += p.Fragment.Offset
	case "host":
		if info.HeaderStart < 0 {
			return Plan{Parts: [][]byte{data}}, nil
		}
		pos = info.HeaderStart + p.Fragment.Offset
	}
	if pos <= 0 || pos >= len(data) {
		return Plan{}, fmt.Errorf("split position %d outside payload", pos)
	}
	if p.Fragment.Mode == "split" {
		return Plan{Parts: [][]byte{data[:pos], data[pos:]}}, nil
	}
	if info.Protocol != "tls" {
		return Plan{}, ErrUnsupported
	}
	if pos <= 5 || pos >= info.RecordEnd {
		return Plan{}, fmt.Errorf("TLS split must be inside first record payload")
	}
	// Two new record headers; the concatenated handshake bytes are identical.
	first := make([]byte, 5+pos-5)
	copy(first, data[:pos])
	binary.BigEndian.PutUint16(first[3:5], uint16(pos-5))
	second := make([]byte, 5+info.RecordEnd-pos)
	copy(second[:3], data[:3])
	binary.BigEndian.PutUint16(second[3:5], uint16(info.RecordEnd-pos))
	copy(second[5:], data[pos:info.RecordEnd])
	parts := [][]byte{first, second}
	if info.RecordEnd < len(data) {
		parts = append(parts, data[info.RecordEnd:])
	}
	return Plan{Parts: parts}, nil
}

// WriteTo handles short writes. Once any bytes have been written, an error
// must close the connection: replaying the original would corrupt the stream.
func (p Plan) WriteTo(w io.Writer) (int64, error) {
	var total int64
	for _, part := range p.Parts {
		for len(part) > 0 {
			n, err := w.Write(part)
			if n < 0 || n > len(part) {
				return total, fmt.Errorf("invalid writer count %d", n)
			}
			total += int64(n)
			part = part[n:]
			if err != nil {
				return total, err
			}
			if n == 0 {
				return total, io.ErrShortWrite
			}
		}
	}
	return total, nil
}
