package socks5

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

type script struct {
	r *bytes.Reader
	w bytes.Buffer
}

func (s *script) Read(b []byte) (int, error)  { return s.r.Read(b) }
func (s *script) Write(b []byte) (int, error) { return s.w.Write(b) }
func newScript(b []byte) *script              { return &script{r: bytes.NewReader(b)} }

func TestAddressVectors(t *testing.T) {
	for _, tc := range []struct {
		address string
		wire    []byte
	}{
		{"192.0.2.1:443", []byte{1, 192, 0, 2, 1, 1, 187}},
		{"example.com:80", append([]byte{3, 11}, append([]byte("example.com"), 0, 80)...)},
		{"[::1]:65535", []byte{4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 255, 255}},
	} {
		b, err := encodeAddress(tc.address)
		if err != nil || !bytes.Equal(b, tc.wire) {
			t.Fatalf("%s: %x %v", tc.address, b, err)
		}
		address, err := readAddress(bytes.NewReader(b[1:]), b[0], false)
		if err != nil || address != tc.address {
			t.Fatal(address, err)
		}
		for i := 1; i < len(b); i++ {
			if _, err := readAddress(bytes.NewReader(b[1:i]), b[0], false); err == nil {
				t.Fatal("truncation accepted")
			}
		}
	}
	for _, bad := range []string{"", ":80", "a:0", "a:65536", "a:-1", "a:bad", "[fe80::1%eth0]:80", "a..b:80", "a/b:80", "-host:80", strings.Repeat("a", 64) + ".com:80"} {
		if _, err := encodeAddress(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestRequestNoOverread(t *testing.T) {
	addr, _ := encodeAddress("example.com:443")
	wire := append([]byte{5, 1, 0, 5, 1, 0}, addr...)
	wire = append(wire, []byte("application")...)
	s := newScript(wire)
	target, err := Request(s, Credentials{})
	if err != nil || target != "example.com:443" {
		t.Fatal(target, err)
	}
	if !bytes.Equal(s.w.Bytes(), []byte{5, 0}) {
		t.Fatalf("reply %x", s.w.Bytes())
	}
	rest, _ := io.ReadAll(s.r)
	if string(rest) != "application" {
		t.Fatalf("overread %q", rest)
	}
}

func TestAuthenticationAndRejections(t *testing.T) {
	auth := Credentials{Username: "alice", Password: "secret"}
	addr, _ := encodeAddress("127.0.0.1:80")
	good := append([]byte{5, 2, 0, 2, 1, 5}, []byte("alice")...)
	good = append(good, 6)
	good = append(good, []byte("secret")...)
	good = append(good, 5, 1, 0)
	good = append(good, addr...)
	s := newScript(good)
	if _, err := Request(s, auth); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(s.w.Bytes(), []byte{5, 2, 1, 0}) {
		t.Fatalf("%x", s.w.Bytes())
	}
	wrong := bytes.Replace(good, []byte("secret"), []byte("wrong!"), 1)
	s = newScript(wrong)
	if _, err := Request(s, auth); !errors.Is(err, ErrAuth) || !bytes.Equal(s.w.Bytes(), []byte{5, 2, 1, 1}) {
		t.Fatalf("%x %v", s.w.Bytes(), err)
	}
	for _, tc := range []struct {
		wire []byte
		auth Credentials
		want []byte
	}{
		{[]byte{5, 1, 0}, auth, []byte{5, 255}},
		{[]byte{5, 1, 2}, Credentials{}, []byte{5, 255}},
		{[]byte{5, 1, 2, 2, 1}, auth, []byte{5, 2, 1, 1}},
		{[]byte{5, 1, 2, 1, 0}, auth, []byte{5, 2, 1, 1}},
		{[]byte{5, 1, 0, 5, 3, 0, 1}, Credentials{}, append([]byte{5, 0}, []byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0}...)},
		{[]byte{5, 1, 0, 5, 1, 0, 99}, Credentials{}, append([]byte{5, 0}, []byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0}...)},
		{[]byte{5, 1, 0, 5, 1, 1, 1}, Credentials{}, append([]byte{5, 0}, []byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0}...)},
	} {
		s := newScript(tc.wire)
		if _, err := Request(s, tc.auth); err == nil || !bytes.Equal(s.w.Bytes(), tc.want) {
			t.Errorf("input=%x output=%x err=%v", tc.wire, s.w.Bytes(), err)
		}
	}
	// Every truncated prefix of a successful authenticated handshake must fail.
	for i := 0; i < len(good); i++ {
		if _, err := Request(newScript(good[:i]), auth); err == nil {
			t.Fatalf("accepted prefix %d", i)
		}
	}
	for _, c := range []Credentials{{Username: "a"}, {Password: "b"}, {Username: "a", Password: strings.Repeat("x", 256)}} {
		if err := c.Validate(); err == nil {
			t.Fatal("invalid credentials accepted")
		}
	}
}

func TestReplyVectors(t *testing.T) {
	var b bytes.Buffer
	if err := Reply(&b, 0, &net.TCPAddr{IP: net.ParseIP("::1"), Port: 1234}); err != nil {
		t.Fatal(err)
	}
	raw := b.Bytes()
	addr, err := readAddress(bytes.NewReader(raw[4:]), raw[3], true)
	if err != nil || addr != "[::1]:1234" {
		t.Fatal(addr, err)
	}
}

func TestBackendNegotiation(t *testing.T) {
	target, _ := encodeAddress("never-resolve.invalid:443")
	auth := Credentials{Username: "user", Password: "pass"}
	for _, tc := range []struct {
		auth    Credentials
		wire    []byte
		wantErr bool
	}{
		{Credentials{}, []byte{5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0}, false},
		{auth, []byte{5, 2, 1, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0}, false},
		{auth, []byte{5, 0}, true}, // downgrade is forbidden
		{auth, []byte{5, 2, 1, 1}, true},
		{Credentials{}, []byte{5, 0, 5, 5, 0, 1}, true},
		{Credentials{}, []byte{5, 0, 4, 0, 0, 1}, true},
		{Credentials{}, []byte{5, 0, 5, 0, 1, 1}, true},
		{Credentials{}, []byte{5, 0, 5, 0, 0, 99}, true},
	} {
		s := newScript(append(bytes.Clone(tc.wire), []byte("tail")...))
		err := negotiate(s, tc.auth, target)
		if (err != nil) != tc.wantErr {
			t.Fatalf("%x: %v", tc.wire, err)
		}
		if !tc.wantErr {
			rest, _ := io.ReadAll(s.r)
			if string(rest) != "tail" {
				t.Fatal("over-read reply")
			}
			if !bytes.Contains(s.w.Bytes(), []byte("never-resolve.invalid")) {
				t.Fatal("target not forwarded")
			}
		}
	}
	if !strings.Contains(ReplyError(5).Error(), "code 5") {
		t.Fatal("reply code missing")
	}
}

// A custom dialer backed by net.Pipe makes dialer lifetime tests independent of
// routing, DNS, and external services.
type pipeDialer struct{ fn func(net.Conn) }

func (d pipeDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	a, b := net.Pipe()
	go func() { defer b.Close(); d.fn(b) }()
	return a, nil
}

func TestDialerLifetime(t *testing.T) {
	seen := make(chan string, 1)
	d := Dialer{Address: "backend.local:1080", Forward: pipeDialer{fn: func(c net.Conn) {
		c.SetDeadline(time.Now().Add(3 * time.Second))
		addr, err := Request(c, Credentials{})
		if err != nil {
			seen <- "error"
			return
		}
		seen <- addr
		if err := Reply(c, 0, nil); err != nil {
			return
		}
		io.Copy(c, c)
	}}}
	ctx, cancel := context.WithCancel(context.Background())
	c, err := d.DialContext(ctx, "tcp", "never-resolve.invalid:443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// Cancelling a successful DialContext must not close its returned connection.
	cancel()
	c.SetDeadline(time.Now().Add(time.Second))
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 4)
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "ping" {
		t.Fatal(string(b), err)
	}
	if target := <-seen; target != "never-resolve.invalid:443" {
		t.Fatal(target)
	}
}

func TestDialerCancelAndTimeout(t *testing.T) {
	for _, cancelNow := range []bool{false, true} {
		connected := make(chan struct{})
		released := make(chan struct{})
		d := Dialer{Address: "backend:1080", Timeout: 50 * time.Millisecond, Forward: pipeDialer{fn: func(c net.Conn) {
			defer close(released)
			close(connected)
			io.Copy(io.Discard, c)
		}}}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() { _, err := d.DialContext(ctx, "tcp", "example.com:443"); done <- err }()
		<-connected
		if cancelNow {
			cancel()
		}
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("expected failure")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("dial stuck")
		}
		select {
		case <-released:
		case <-time.After(time.Second):
			t.Fatal("failed dial leaked connection")
		}
	}
}

func TestDialerValidation(t *testing.T) {
	for _, tc := range []struct {
		d               Dialer
		network, target string
	}{
		{Dialer{}, "udp", "example.com:443"},
		{Dialer{Auth: Credentials{Username: "only"}}, "tcp", "example.com:443"},
		{Dialer{}, "tcp", "bad"},
		{Dialer{Address: "bad"}, "tcp", "example.com:443"},
	} {
		if _, err := tc.d.DialContext(context.Background(), tc.network, tc.target); err == nil {
			t.Fatal("invalid dial accepted")
		}
	}
}

func FuzzRequest(f *testing.F) {
	f.Add([]byte{5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 1, 187})
	f.Add([]byte{5, 1, 2, 1, 1, 'u', 1, 'p', 5, 1, 0, 3, 1, 'a', 0, 80})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 2048 {
			return
		}
		_, _ = Request(newScript(b), Credentials{})
		_, _ = Request(newScript(b), Credentials{Username: "u", Password: "p"})
	})
}

func TestProbeAuthenticatesWithoutCONNECT(t *testing.T) {
	for _, auth := range []Credentials{{}, {Username: "u", Password: "p"}} {
		observed := make(chan error, 1)
		d := Dialer{Address: "local-backend:1080", Auth: auth, Forward: pipeDialer{fn: func(c net.Conn) {
			c.SetDeadline(time.Now().Add(time.Second))
			_, err := Request(c, auth)
			observed <- err
		}}}
		if err := d.Probe(context.Background()); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-observed:
			if !errors.Is(err, io.EOF) {
				t.Fatalf("probe should close before CONNECT: %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("probe leaked connection")
		}
	}
}
