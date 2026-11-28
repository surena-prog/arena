// Package relay exposes the stream engine through a fixed-upstream TCP relay
// or a SOCKS5 CONNECT listener. It is not a transparent VPN or an HTTP proxy.
package relay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"dpi-core/core"
	"dpi-core/core/engine"
	"dpi-core/core/socks5"
)

type Server struct {
	Config             core.Config // immutable while serving
	Upstream           string      // fixed target; mutually exclusive with SOCKS5
	SOCKS5             bool
	Auth               socks5.Credentials
	AllowRemote        bool           // non-loopback SOCKS requires both this and authentication
	Backend            *socks5.Dialer // nil means direct; no fallback if backend fails
	HandshakeTimeout   time.Duration
	FirstFlightTimeout time.Duration
	IdleTimeout        time.Duration
	MaxConnections     int
}

// Validate checks listener and route configuration without accepting connections.
func (s Server) Validate(addr net.Addr) error {
	if err := s.Config.Validate(); err != nil {
		return err
	}
	if s.SOCKS5 {
		if s.Upstream != "" {
			return fmt.Errorf("SOCKS5 and fixed upstream are mutually exclusive")
		}
		if err := s.Auth.Validate(); err != nil {
			return err
		}
		addr, ok := addr.(*net.TCPAddr)
		if !ok {
			return fmt.Errorf("SOCKS5 requires a TCP listener")
		}
		if !addr.IP.IsLoopback() && (!s.AllowRemote || !s.Auth.Enabled()) {
			return fmt.Errorf("non-loopback SOCKS5 requires AllowRemote and authentication")
		}
	} else {
		host, port, err := net.SplitHostPort(s.Upstream)
		if err != nil {
			return fmt.Errorf("upstream: %w", err)
		}
		n, err := strconv.Atoi(port)
		if host == "" || err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("invalid upstream host or port")
		}
	}
	if s.Backend != nil {
		backend := *s.Backend // never mutate caller-owned configuration
		if err := backend.Auth.Validate(); err != nil {
			return err
		}
		host, port, err := net.SplitHostPort(backend.Address)
		n, portErr := strconv.Atoi(port)
		if err != nil || host == "" || portErr != nil || n < 1 || n > 65535 {
			return fmt.Errorf("invalid SOCKS5 backend address")
		}
	}
	return nil
}

func (s Server) Serve(ctx context.Context, l net.Listener) error {
	if err := s.Validate(l.Addr()); err != nil {
		return err
	}
	if s.HandshakeTimeout <= 0 {
		s.HandshakeTimeout = 10 * time.Second
	}
	if s.Backend != nil {
		backend := *s.Backend
		backend.Forward = guardedDialer{listener: l.Addr()}
		s.Backend = &backend
	}
	if s.FirstFlightTimeout <= 0 {
		s.FirstFlightTimeout = 5 * time.Second
	}
	if s.IdleTimeout <= 0 {
		s.IdleTimeout = 2 * time.Minute
	}
	if s.MaxConnections <= 0 {
		s.MaxConnections = 128
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	defer wg.Wait()
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			l.Close()
		case <-done:
		}
	}()
	defer close(done)
	sem := make(chan struct{}, s.MaxConnections)
	for {
		c, err := l.Accept()
		if err != nil {
			stopping := ctx.Err() != nil
			cancel()
			if stopping {
				return nil
			}
			return err
		}
		select {
		case sem <- struct{}{}:
			wg.Add(1)
			go func() { defer wg.Done(); defer func() { <-sem }(); s.handle(ctx, c, l.Addr()) }()
		default:
			c.Close()
		}
	}
}

func (s Server) handle(ctx context.Context, client net.Conn, listener net.Addr) {
	defer client.Close()
	stop := context.AfterFunc(ctx, func() { client.Close() })
	defer stop()
	handshakeCtx, cancel := context.WithTimeout(ctx, s.HandshakeTimeout)
	defer cancel()
	deadline, _ := handshakeCtx.Deadline()
	client.SetDeadline(deadline)
	target := s.Upstream
	if s.SOCKS5 {
		var err error
		target, err = socks5.Request(client, s.Auth)
		if err != nil {
			return
		}
	}
	if remoteLoop(listener, target) {
		if s.SOCKS5 {
			_ = socks5.Reply(client, 2, nil)
		}
		return
	}
	var dialer socks5.ContextDialer = guardedDialer{listener: listener}
	if s.Backend != nil {
		dialer = *s.Backend
	}
	up, err := dialer.DialContext(handshakeCtx, "tcp", target)
	if err != nil {
		if s.SOCKS5 {
			code := byte(1)
			if errors.Is(err, ErrLoop) {
				code = 2
			}
			_ = socks5.Reply(client, code, nil)
		}
		return
	}
	defer up.Close()
	stopUp := context.AfterFunc(ctx, func() { up.Close() })
	defer stopUp()
	if s.SOCKS5 {
		var bound net.Addr
		if s.Backend == nil {
			bound = up.LocalAddr()
		}
		if err := socks5.Reply(client, 0, bound); err != nil {
			return
		}
	}
	cancel() // negotiation is complete; only the outer lifetime remains
	client.SetDeadline(time.Time{})
	targetHost, targetPort, _ := net.SplitHostPort(target)
	targetIP, _ := netip.ParseAddr(targetHost)
	if s.Backend == nil {
		h, _, _ := net.SplitHostPort(up.RemoteAddr().String())
		targetIP, _ = netip.ParseAddr(h)
	}
	port, _ := strconv.Atoi(targetPort)
	// Reverse traffic starts immediately so server-first protocols do not stall.
	var reverse sync.WaitGroup
	reverse.Add(1)
	go func() { defer reverse.Done(); pump(client, up, s.IdleTimeout); closeWrite(client) }()
	defer func() { up.Close(); client.Close(); reverse.Wait() }()
	data, info, inspectErr := readFirst(client, s.FirstFlightTimeout)
	client.SetReadDeadline(time.Time{})
	plan := engine.Plan{Parts: [][]byte{data}}
	if inspectErr == nil {
		host := info.Host
		// A SOCKS domain remains useful policy metadata when SNI/Host is absent.
		if host == "" {
			if _, err := netip.ParseAddr(targetHost); err != nil {
				host = targetHost
			}
		}
		if p := s.Config.SelectProfile(core.Conn{Host: host, IP: targetIP, Port: port, L4: "tcp", L7: info.Protocol}); p != nil {
			if transformed, err := engine.Transform(data, *p); err == nil {
				plan = transformed
			}
		}
	}
	up.SetWriteDeadline(time.Now().Add(s.IdleTimeout))
	if _, err := plan.WriteTo(up); err != nil {
		return
	}
	if inspectErr != nil && !errors.Is(inspectErr, engine.ErrNeedMore) && !errors.Is(inspectErr, engine.ErrMalformed) && !errors.Is(inspectErr, engine.ErrUnsupported) {
		var ne net.Error
		if !errors.As(inspectErr, &ne) || !ne.Timeout() {
			closeWrite(up)
			reverse.Wait()
			return
		}
	}
	pump(up, client, s.IdleTimeout)
	closeWrite(up)
	reverse.Wait()
}

func readFirst(c net.Conn, timeout time.Duration) ([]byte, engine.Info, error) {
	c.SetReadDeadline(time.Now().Add(timeout))
	b := make([]byte, 0, 4096)
	var info engine.Info
	for len(b) < engine.MaxFirstFlight {
		size := 4096
		if engine.MaxFirstFlight-len(b) < size {
			size = engine.MaxFirstFlight - len(b)
		}
		buf := make([]byte, size)
		n, readErr := c.Read(buf)
		b = append(b, buf[:n]...)
		var err error
		info, err = engine.Inspect(b)
		if err != engine.ErrNeedMore {
			return b, info, err
		}
		if readErr != nil {
			return b, info, readErr
		}
	}
	return b, info, engine.ErrMalformed
}

func closeWrite(c net.Conn) {
	if tcp, ok := c.(*net.TCPConn); ok {
		tcp.CloseWrite()
	}
}

func pump(dst, src net.Conn, idle time.Duration) {
	b := make([]byte, 32*1024)
	for {
		src.SetReadDeadline(time.Now().Add(idle))
		n, err := src.Read(b)
		if n > 0 {
			dst.SetWriteDeadline(time.Now().Add(idle))
			if _, e := (engine.Plan{Parts: [][]byte{b[:n]}}).WriteTo(dst); e != nil {
				return
			}
		}
		if err != nil {
			if err != io.EOF {
				dst.Close()
			}
			return
		}
	}
}
