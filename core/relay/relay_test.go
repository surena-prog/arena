package relay

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"net/http/httptest"
	"testing"
	"time"

	"dpi-core/core"
	"dpi-core/core/socks5"
)

func start(t *testing.T, upstream string, cfg core.Config) (string, context.CancelFunc, <-chan error) {
	return startServer(t, Server{Config: cfg, Upstream: upstream, FirstFlightTimeout: time.Second, IdleTimeout: 2 * time.Second})
}

func wait(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown hung")
	}
}

func TestRelayHTTPHalfCloseAndFailOpen(t *testing.T) {
	for _, input := range []string{"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n", "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", "opaque data"} {
		t.Run(input, func(t *testing.T) {
			target, got := captureUpstream(t)
			p, _ := core.ParseStrategySpec("split(sni_mid),http_case")
			p.Name = "http"
			p.Filter.L7 = []string{"http"}
			address, cancel, done := start(t, target, core.Config{Version: 1, Profiles: []core.Profile{p}})
			c, err := net.DialTimeout("tcp", address, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(4 * time.Second))
			c.Write([]byte(input[:2]))
			c.Write([]byte(input[2:]))
			c.(*net.TCPConn).CloseWrite()
			response, err := io.ReadAll(c)
			if err != nil || string(response) != "response" {
				t.Fatalf("%q %v", response, err)
			}
			want := []byte(input)
			if input == "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n" {
				want = bytes.Replace(want, []byte("Host:"), []byte("hOsT:"), 1)
			}
			if b := received(t, got); b != string(want) {
				t.Fatalf("upstream %q", b)
			}
			cancel()
			wait(t, done)
		})
	}
}

func TestRealTLSHandshakeThroughRecordFragmentation(t *testing.T) {
	t.Run("fixed-upstream", func(t *testing.T) { testTLSRecordFragmentation(t, false) })
	t.Run("socks5", func(t *testing.T) { testTLSRecordFragmentation(t, true) })
}

func testTLSRecordFragmentation(t *testing.T, proxy bool) {
	// Trust only the local test certificate, with hostname verification enabled.
	certSource := httptest.NewTLSServer(nil)
	certs := certSource.TLS.Certificates
	roots := x509.NewCertPool()
	roots.AddCert(certSource.Certificate())
	certSource.Close()
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	observed := make(chan bool, 1)
	up := tls.NewListener(tapListener{Listener: raw, observed: observed}, &tls.Config{Certificates: certs, MinVersion: tls.VersionTLS12})
	defer up.Close()
	served := make(chan error, 1)
	go func() {
		c, err := up.Accept()
		if err != nil {
			served <- err
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(4 * time.Second))
		b := make([]byte, 4)
		_, err = io.ReadFull(c, b)
		if err == nil && string(b) == "ping" {
			_, err = c.Write([]byte("pong"))
		}
		served <- err
	}()
	p, _ := core.ParseStrategySpec("tlsrec(sni_mid)")
	p.Name = "tls"
	p.Filter.L7 = []string{"tls"}
	cfg := core.Config{Version: 1, Profiles: []core.Profile{p}}
	target := up.Addr().String()
	server := Server{Config: cfg, Upstream: target, FirstFlightTimeout: time.Second, IdleTimeout: 2 * time.Second}
	if proxy {
		server.Upstream = ""
		server.SOCKS5 = true
	}
	address, cancel, done := startServer(t, server)
	var rawClient net.Conn
	if proxy {
		rawClient, err = (socks5.Dialer{Address: address}).DialContext(context.Background(), "tcp", target)
	} else {
		rawClient, err = net.DialTimeout("tcp", address, 3*time.Second)
	}
	if err != nil {
		t.Fatal(err)
	}
	c := tls.Client(rawClient, &tls.Config{ServerName: "example.com", RootCAs: roots, MinVersion: tls.VersionTLS12})
	defer c.Close()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	if err := c.Handshake(); err != nil {
		t.Fatal(err)
	}
	if _, err = c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 4)
	if _, err = io.ReadFull(c, b); err != nil || string(b) != "pong" {
		t.Fatalf("%q %v", b, err)
	}
	if err := <-served; err != nil {
		t.Fatal(err)
	}
	select {
	case fragmented := <-observed:
		if !fragmented {
			t.Fatal("handshake passed without record fragmentation")
		}
	case <-time.After(time.Second):
		t.Fatal("no observed ClientHello")
	}
	c.Close()
	cancel()
	wait(t, done)
}

func TestCancelActiveConnection(t *testing.T) {
	up, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := up.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	address, cancel, done := start(t, up.Addr().String(), *core.DefaultConfig())
	c, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	select {
	case upstream := <-accepted:
		defer upstream.Close()
	case <-time.After(3 * time.Second):
		t.Fatal("dial stalled")
	}
	cancel()
	wait(t, done)
}

type tapListener struct {
	net.Listener
	observed chan bool
}

func (l tapListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &tapConn{Conn: c, observed: l.observed}, nil
}

type tapConn struct {
	net.Conn
	prefix   []byte
	checked  bool
	observed chan bool
}

func (c *tapConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if !c.checked {
		count := n
		if count > 9-len(c.prefix) {
			count = 9 - len(c.prefix)
		}
		c.prefix = append(c.prefix, b[:count]...)
		if len(c.prefix) == 9 {
			c.checked = true
			record := int(binary.BigEndian.Uint16(c.prefix[3:5]))
			handshake := int(c.prefix[6])<<16 | int(c.prefix[7])<<8 | int(c.prefix[8])
			c.observed <- record < handshake+4
		}
	}
	return n, err
}
