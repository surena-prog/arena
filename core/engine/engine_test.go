package engine

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"dpi-core/core"
)

func clientHello(t testing.TB) []byte {
	t.Helper()
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer client.Close()
		c := tls.Client(client, &tls.Config{ServerName: "www.example.com", MinVersion: tls.VersionTLS12})
		_ = c.Handshake()
	}()
	server.SetReadDeadline(time.Now().Add(3 * time.Second))
	h := make([]byte, 5)
	if _, err := io.ReadFull(server, h); err != nil {
		server.Close()
		t.Fatal(err)
	}
	b := make([]byte, int(binary.BigEndian.Uint16(h[3:5])))
	if _, err := io.ReadFull(server, b); err != nil {
		server.Close()
		t.Fatal(err)
	}
	server.Close()
	<-done
	return append(h, b...)
}

func TestInspectTLS(t *testing.T) {
	b := clientHello(t)
	info, err := Inspect(b)
	if err != nil || info.Host != "www.example.com" || string(b[info.HostStart:info.HostEnd]) != info.Host {
		t.Fatalf("%+v %v", info, err)
	}
	for n := 0; n < len(b); n++ {
		if _, err := Inspect(b[:n]); !errors.Is(err, ErrNeedMore) {
			t.Fatalf("prefix %d: %v", n, err)
		}
	}
}

func TestTLSRecordFragment(t *testing.T) {
	b := clientHello(t)
	original := bytes.Clone(b)
	p, _ := core.ParseStrategySpec("tlsrec(sni_mid)")
	// Preserve any following records byte for byte.
	tail := []byte{23, 3, 3, 0, 1, 42}
	b = append(b, tail...)
	plan, err := Transform(b, p)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Parts) != 3 {
		t.Fatalf("parts=%d", len(plan.Parts))
	}
	var hs []byte
	for _, part := range plan.Parts[:2] {
		if int(binary.BigEndian.Uint16(part[3:5])) != len(part)-5 {
			t.Fatal("bad record length")
		}
		hs = append(hs, part[5:]...)
	}
	if !bytes.Equal(hs, original[5:]) || !bytes.Equal(plan.Parts[2], tail) {
		t.Fatal("handshake or tail changed")
	}
	if !bytes.Equal(b[:len(original)], original) {
		t.Fatal("input mutated")
	}
	plan.Parts[0][0] = 0
	if b[0] != 22 {
		t.Fatal("output aliases input")
	}
}

func TestHTTP(t *testing.T) {
	b := []byte("GET / HTTP/1.1\r\nHost: www.example.com\r\nX-Test: Host: keep\r\n\r\nHost: body")
	p, _ := core.ParseStrategySpec("split(sni_mid),http_case,dom_case")
	info, err := Inspect(b)
	if err != nil || info.Host != "www.example.com" {
		t.Fatalf("%+v %v", info, err)
	}
	plan, err := Transform(b, p)
	if err != nil {
		t.Fatal(err)
	}
	out := bytes.Join(plan.Parts, nil)
	want := []byte("GET / HTTP/1.1\r\nhOsT: WwW.eXaMpLe.CoM\r\nX-Test: Host: keep\r\n\r\nHost: body")
	if !bytes.Equal(out, want) {
		t.Fatalf("got %q", out)
	}
	if !bytes.Contains(b, []byte("Host: www.example.com")) {
		t.Fatal("mutated input")
	}
	for _, bad := range []string{"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", "GET / HTTP/1.1\r\nHost: \r\n\r\n", "GET / HTTP/1.1\r\nHost: a:bad\r\n\r\n"} {
		if _, err := Inspect([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestMissingSNIAndUnknown(t *testing.T) {
	p, _ := core.ParseStrategySpec("split(sni)")
	for _, b := range [][]byte{[]byte("unknown"), []byte("GET / HTTP/1.0\r\n\r\n")} {
		plan, err := Transform(b, p)
		if err != nil || !bytes.Equal(bytes.Join(plan.Parts, nil), b) {
			t.Fatalf("%v %v", plan, err)
		}
	}
}

type shortWriter struct{ bytes.Buffer }

func (w *shortWriter) Write(b []byte) (int, error) {
	if len(b) > 2 {
		b = b[:2]
	}
	return w.Buffer.Write(b)
}

type zeroWriter struct{}

func (zeroWriter) Write([]byte) (int, error) { return 0, nil }
func TestWriteTo(t *testing.T) {
	p := Plan{Parts: [][]byte{[]byte("hello"), []byte("world")}}
	w := new(shortWriter)
	n, err := p.WriteTo(w)
	if n != 10 || err != nil || w.String() != "helloworld" {
		t.Fatal(n, err, w.String())
	}
	if _, err := p.WriteTo(zeroWriter{}); err != io.ErrShortWrite {
		t.Fatal(err)
	}
}

func FuzzInspect(f *testing.F) {
	f.Add(clientHello(f))
	f.Add([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	f.Add([]byte{22, 3, 3, 0, 1, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		info, err := Inspect(b)
		if err == nil && info.HostStart >= 0 {
			if info.HostEnd > len(b) || info.HostEnd <= info.HostStart {
				t.Fatal("invalid bounds")
			}
		}
		p, _ := core.ParseStrategySpec("tlsrec(sni_mid)")
		_, _ = Transform(b, p)
	})
}

func BenchmarkTLSRecordTransform(b *testing.B) {
	data := clientHello(b)
	p, _ := core.ParseStrategySpec("tlsrec(sni_mid)")
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Transform(data, p); err != nil {
			b.Fatal(err)
		}
	}
}
