package packet

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func fixture(v6 bool) []byte {
	ip := 20
	if v6 {
		ip = 40
	}
	b := make([]byte, ip+20+11)
	if v6 {
		b[0] = 0x60
		b[6] = 6
		b[7] = 64
		b[23] = 1
		b[39] = 2
	} else {
		b[0] = 0x45
		b[8] = 64
		b[9] = 6
		copy(b[12:20], []byte{192, 0, 2, 1, 203, 0, 113, 1})
	}
	binary.BigEndian.PutUint16(b[ip:ip+2], 23456)
	binary.BigEndian.PutUint16(b[ip+2:ip+4], 443)
	binary.BigEndian.PutUint32(b[ip+4:ip+8], 0xfffffffc)
	b[ip+12] = 0x50
	b[ip+13] = 0x18
	copy(b[ip+20:], "hello world")
	fix(b, tcpView{ip: ip, tcp: 20, v6: v6})
	return b
}

func verify(t *testing.T, b []byte, v tcpView) {
	t.Helper()
	if !v.v6 && Checksum(b[:v.ip]) != 0 {
		t.Fatal("bad IPv4 checksum")
	}
	old := binary.BigEndian.Uint16(b[v.ip+16 : v.ip+18])
	copyB := bytes.Clone(b)
	fix(copyB, v)
	if binary.BigEndian.Uint16(copyB[v.ip+16:v.ip+18]) != old {
		t.Fatal("bad TCP checksum")
	}
}

func TestChecksumVector(t *testing.T) {
	// RFC 1071 example, expected one's-complement sum 0xddf2.
	if got := Checksum([]byte{0, 1, 0xf2, 3, 0xf4, 0xf5, 0xf6, 0xf7}); got != 0x220d {
		t.Fatalf("%x", got)
	}
	if Checksum([]byte{1}) != 0xfeff {
		t.Fatal("odd byte")
	}
}

func TestSplitAndDecoy(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		b := fixture(v6)
		original := bytes.Clone(b)
		v, _ := parse(b)
		start := v.ip + v.tcp
		parts, err := Split(b, 6)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range parts {
			verify(t, p, v)
		}
		if !bytes.Equal(append(bytes.Clone(parts[0][start:]), parts[1][start:]...), b[start:]) {
			t.Fatal("changed payload")
		}
		if binary.BigEndian.Uint32(parts[1][v.ip+4:v.ip+8]) != 2 {
			t.Fatal("sequence wraparound")
		}
		if parts[0][v.ip+13]&8 != 0 || parts[1][v.ip+13]&8 == 0 {
			t.Fatal("PSH flags")
		}
		decoy, err := Decoy(b, []byte("example decoy"), 3)
		if err != nil {
			t.Fatal(err)
		}
		repaired := bytes.Clone(decoy)
		fix(repaired, v)
		if bytes.Equal(repaired, decoy) {
			t.Fatal("decoy checksum must be invalid")
		}
		if v6 && decoy[7] != 3 || !v6 && decoy[8] != 3 {
			t.Fatal("TTL")
		}
		if !bytes.Equal(b, original) {
			t.Fatal("input changed")
		}
	}
}

func TestRejectUnsafe(t *testing.T) {
	for _, flags := range []byte{1, 2, 4, 32} {
		b := fixture(false)
		b[33] |= flags
		if _, err := Split(b, 1); err == nil {
			t.Fatalf("accepted flag %d", flags)
		}
	}
	b := fixture(false)
	b[6] = 0x20
	if _, err := Split(b, 1); err == nil {
		t.Fatal("accepted IP fragment")
	}
	b = fixture(true)
	b[6] = 0
	if _, err := Decoy(b, []byte{1}, 1); err == nil {
		t.Fatal("accepted extension header")
	}
}

func FuzzPacket(f *testing.F) {
	f.Add(fixture(false), 3)
	f.Add(fixture(true), 5)
	f.Fuzz(func(t *testing.T, b []byte, n int) { _, _ = Split(b, n); _, _ = Decoy(b, []byte("decoy"), 4) })
}

// Fixed pseudoheader vectors independently calculated from the fixture addresses,
// TCP header and "hello world", rather than round-tripping through fix.
func TestTCPPseudoHeaderVectors(t *testing.T) {
	for _, tc := range []struct {
		v6   bool
		want uint16
	}{{false, 0xc297}, {true, 0xc098}} {
		b := fixture(tc.v6)
		v, err := parse(b)
		if err != nil {
			t.Fatal(err)
		}
		if got := binary.BigEndian.Uint16(b[v.ip+16 : v.ip+18]); got != tc.want {
			t.Fatalf("IPv6=%v: checksum %04x want %04x", tc.v6, got, tc.want)
		}
	}
}
