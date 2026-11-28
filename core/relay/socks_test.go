package relay

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"dpi-core/core"
	"dpi-core/core/socks5"
)

func startServer(t *testing.T, s Server) (string, context.CancelFunc, <-chan error) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, l) }()
	t.Cleanup(func() { cancel(); l.Close() })
	return l.Addr().String(), cancel, done
}

func captureUpstream(t *testing.T) (string, <-chan []byte) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	got := make(chan []byte, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		b, _ := io.ReadAll(c)
		got <- b
		c.Write([]byte("response"))
	}()
	return l.Addr().String(), got
}

func exchange(t *testing.T, c net.Conn, input string) {
	t.Helper()
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte(input)); err != nil {
		t.Fatal(err)
	}
	c.(*net.TCPConn).CloseWrite()
	b, err := io.ReadAll(c)
	if err != nil || string(b) != "response" {
		t.Fatalf("%q %v", b, err)
	}
}

func received(t *testing.T, ch <-chan []byte) string {
	t.Helper()
	select {
	case b := <-ch:
		return string(b)
	case <-time.After(4 * time.Second):
		t.Fatal("upstream did not receive payload")
		return ""
	}
}

func TestSOCKSDirectPolicyAndAuth(t *testing.T) {
	for _, auth := range []socks5.Credentials{{}, {Username: "alice", Password: "secret"}} {
		target, got := captureUpstream(t)
		_, port, _ := net.SplitHostPort(target)
		n, _ := strconv.Atoi(port)
		cfg := core.Config{Version: 1, Profiles: []core.Profile{{Name: "http", Filter: core.FilterSpec{IPv4: true, TCPPorts: []int{n}, Hosts: []string{"example.com"}, L7: []string{"http"}}, Obfs: core.ObfsConfig{HostCase: true}}}}
		address, cancel, done := startServer(t, Server{Config: cfg, SOCKS5: true, Auth: auth})
		// The target port (not listener port) and actual resolved IP select policy.
		c, err := (socks5.Dialer{Address: address, Auth: auth}).DialContext(context.Background(), "tcp", target)
		if err != nil {
			t.Fatal(err)
		}
		exchange(t, c, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
		if b := received(t, got); !strings.Contains(b, "hOsT: example.com") {
			t.Fatalf("policy not applied: %q", b)
		}
		cancel()
		wait(t, done)
	}
}

func TestSOCKSChainRemoteDNSAndPolicyMetadata(t *testing.T) {
	target, got := captureUpstream(t)
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	auth := socks5.Credentials{Username: "backend", Password: "private"}
	requested := make(chan string, 1)
	go func() {
		c, err := backend.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(4 * time.Second))
		address, err := socks5.Request(c, auth)
		if err != nil {
			requested <- "error"
			return
		}
		requested <- address
		up, err := net.Dial("tcp", target)
		if err != nil {
			return
		}
		defer up.Close()
		if socks5.Reply(c, 0, nil) != nil {
			return
		}
		reverse := make(chan struct{})
		go func() { io.Copy(c, up); closeWrite(c); close(reverse) }()
		io.Copy(up, c)
		closeWrite(up)
		<-reverse
	}()
	cfg := core.Config{Version: 1, Profiles: []core.Profile{
		// A backend's local IP must NOT masquerade as the remote target IP.
		{Name: "must-not-match", Filter: core.FilterSpec{IPSets: []string{"127.0.0.0/8"}}, Obfs: core.ObfsConfig{DomCase: true}},
		{Name: "host", Filter: core.FilterSpec{Hosts: []string{"never-resolve.invalid"}, TCPPorts: []int{443}}, Obfs: core.ObfsConfig{HostCase: true}},
	}}
	address, cancel, done := startServer(t, Server{Config: cfg, SOCKS5: true, Backend: &socks5.Dialer{Address: backend.Addr().String(), Auth: auth}})
	c, err := (socks5.Dialer{Address: address}).DialContext(context.Background(), "tcp", "never-resolve.invalid:443")
	if err != nil {
		t.Fatal(err)
	}
	exchange(t, c, "GET / HTTP/1.1\r\nHost: never-resolve.invalid\r\n\r\n")
	if b := received(t, got); b != "GET / HTTP/1.1\r\nhOsT: never-resolve.invalid\r\n\r\n" {
		t.Fatalf("wrong policy metadata: %q", b)
	}
	if address := <-requested; address != "never-resolve.invalid:443" {
		t.Fatal(address)
	}
	cancel()
	wait(t, done)
}

func TestSOCKSRejectsSelfAndWrongCredentials(t *testing.T) {
	auth := socks5.Credentials{Username: "user", Password: "secret"}
	address, cancel, done := startServer(t, Server{Config: *core.DefaultConfig(), SOCKS5: true, Auth: auth})
	for _, credentials := range []socks5.Credentials{{}, {Username: "user", Password: "wrong"}} {
		if c, err := (socks5.Dialer{Address: address, Auth: credentials}).DialContext(context.Background(), "tcp", "example.com:443"); err == nil {
			c.Close()
			t.Fatal("unauthorised client accepted")
		}
	}
	for _, target := range []string{address, strings.Replace(address, "127.0.0.1", "localhost", 1)} {
		_, err := (socks5.Dialer{Address: address, Auth: auth}).DialContext(context.Background(), "tcp", target)
		var reply socks5.ReplyError
		if !errors.As(err, &reply) || reply != 2 {
			t.Fatalf("self target %s: %v", target, err)
		}
	}
	cancel()
	wait(t, done)
}

func TestSOCKSBackendFailureNeverFallsBack(t *testing.T) {
	target, got := captureUpstream(t)
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		c, err := backend.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(time.Second))
		if _, err := socks5.Request(c, socks5.Credentials{}); err == nil {
			_ = socks5.Reply(c, 5, nil)
		}
	}()
	address, cancel, done := startServer(t, Server{Config: *core.DefaultConfig(), SOCKS5: true, Backend: &socks5.Dialer{Address: backend.Addr().String()}})
	if c, err := (socks5.Dialer{Address: address}).DialContext(context.Background(), "tcp", target); err == nil {
		c.Close()
		t.Fatal("backend rejection did not fail")
	}
	cancel()
	wait(t, done)
	select {
	case b := <-got:
		t.Fatalf("unexpected direct fallback %q", b)
	default:
	}
}

func TestSOCKSPipelinedApplicationBytes(t *testing.T) {
	target, got := captureUpstream(t)
	host, port, _ := net.SplitHostPort(target)
	ip := net.ParseIP(host).To4()
	n, _ := strconv.Atoi(port)
	address, cancel, done := startServer(t, Server{Config: core.Config{Version: 1}, SOCKS5: true})
	c, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	c.Write([]byte{5, 1, 0})
	method := make([]byte, 2)
	if _, err := io.ReadFull(c, method); err != nil || !bytes.Equal(method, []byte{5, 0}) {
		t.Fatal(method, err)
	}
	req := []byte{5, 1, 0, 1}
	req = append(req, ip...)
	req = append(req, byte(n>>8), byte(n))
	req = append(req, []byte("application bytes")...)
	c.Write(req)
	c.(*net.TCPConn).CloseWrite()
	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil || reply[1] != 0 {
		t.Fatal(reply, err)
	}
	response, err := io.ReadAll(c)
	if err != nil || string(response) != "response" {
		t.Fatal(string(response), err)
	}
	if b := received(t, got); b != "application bytes" {
		t.Fatalf("lost/duplicated bytes %q", b)
	}
	cancel()
	wait(t, done)
}

func TestSOCKSPartialHandshakeShutdownAndLimit(t *testing.T) {
	address, cancel, done := startServer(t, Server{Config: *core.DefaultConfig(), SOCKS5: true, MaxConnections: 1})
	c, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	c.Write([]byte{5, 1, 0})
	response := make([]byte, 2)
	if _, err := io.ReadFull(c, response); err != nil {
		t.Fatal(err)
	} // proves first slot is occupied
	second, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	second.SetDeadline(time.Now().Add(time.Second))
	second.Write([]byte{5, 1, 0})
	if _, err := second.Read(response); err == nil {
		t.Fatal("connection limit not enforced")
	} else if e, ok := err.(net.Error); ok && e.Timeout() {
		t.Fatal("excess connection was not closed")
	}
	cancel()
	wait(t, done)
}

func TestSOCKSHandshakeTimeout(t *testing.T) {
	address, cancel, done := startServer(t, Server{Config: *core.DefaultConfig(), SOCKS5: true, HandshakeTimeout: 30 * time.Millisecond})
	c, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	c.Write([]byte{5})
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("incomplete greeting accepted")
	} else if e, ok := err.(net.Error); ok && e.Timeout() {
		t.Fatal("negotiation timeout not enforced")
	}
	cancel()
	wait(t, done)
}

func TestSOCKSRemoteListenerSafety(t *testing.T) {
	for _, s := range []Server{
		{Config: *core.DefaultConfig(), SOCKS5: true},
		{Config: *core.DefaultConfig(), SOCKS5: true, AllowRemote: true},
		{Config: *core.DefaultConfig(), SOCKS5: true, Auth: socks5.Credentials{Username: "user", Password: "pass"}},
	} {
		l, err := net.Listen("tcp", "0.0.0.0:0")
		if err != nil {
			t.Fatal(err)
		}
		err = s.Serve(context.Background(), l)
		l.Close()
		if err == nil || !strings.Contains(err.Error(), "non-loopback") {
			t.Fatalf("unsafe listener: %v", err)
		}
	}
}

func TestGuardedDialLoops(t *testing.T) {
	listener := &net.TCPAddr{IP: net.ParseIP("0.0.0.0"), Port: 1080}
	for _, host := range []string{"127.0.0.1", "::1", "0.0.0.0", "::ffff:127.0.0.1"} {
		if !loops(listener, netip.MustParseAddr(host), "1080") {
			t.Fatalf("missed loop %s", host)
		}
	}
	if loops(listener, netip.MustParseAddr("203.0.113.1"), "1080") {
		t.Fatal("false positive external IP")
	}
	if loops(listener, netip.MustParseAddr("127.0.0.1"), "1081") {
		t.Fatal("false positive other port")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err = (guardedDialer{listener: l.Addr()}).DialContext(ctx, "tcp", l.Addr().String())
	if !errors.Is(err, ErrLoop) {
		t.Fatal(err)
	}
}

func TestSOCKSBackendSelfLoop(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	server := Server{Config: *core.DefaultConfig(), SOCKS5: true, Backend: &socks5.Dialer{Address: l.Addr().String()}}
	go func() { done <- server.Serve(ctx, l) }()
	c, err := (socks5.Dialer{Address: l.Addr().String(), Timeout: time.Second}).DialContext(context.Background(), "tcp", "never-resolve.invalid:443")
	if err == nil {
		c.Close()
		t.Fatal("backend pointing at the listener must fail")
	}
	cancel()
	wait(t, done)
}

func TestGuardNormalisesPort(t *testing.T) {
	listener := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1080}
	if !loops(listener, netip.MustParseAddr("127.0.0.1"), "01080") {
		t.Fatal("leading zero port bypassed loop check")
	}
}

func TestSOCKSIPv6(t *testing.T) {
	up, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	defer up.Close()
	got := make(chan []byte, 1)
	go func() {
		c, err := up.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		b, _ := io.ReadAll(c)
		got <- b
		c.Write([]byte("response"))
	}()
	cfg := core.Config{Version: 1, Profiles: []core.Profile{{Name: "ipv6", Filter: core.FilterSpec{IPv6: true, L7: []string{"http"}}, Obfs: core.ObfsConfig{HostCase: true}}}}
	address, cancel, done := startServer(t, Server{Config: cfg, SOCKS5: true})
	c, err := (socks5.Dialer{Address: address}).DialContext(context.Background(), "tcp", up.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	exchange(t, c, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	if b := received(t, got); !strings.Contains(b, "hOsT: example.com") {
		t.Fatalf("IPv6 policy not applied: %q", b)
	}
	cancel()
	wait(t, done)
}
