package socks5

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"time"
)

// ContextDialer is compatible with net.Dialer and other proxy transports.
type ContextDialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

// Dialer uses an already-running SOCKS5 backend (e.g. xray/sing-box). Names
// are sent to that backend, not resolved locally. There is NO direct fallback.
// RemoteAddr of the result is the backend, not the final destination.
type Dialer struct {
	Address string
	Auth    Credentials
	Timeout time.Duration
	Forward ContextDialer
}

func (d Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" {
		return nil, errors.New("SOCKS5 dialer supports tcp only")
	}
	target, err := encodeAddress(address)
	if err != nil {
		return nil, err
	}
	return d.open(ctx, func(c io.ReadWriter) error { return negotiate(c, d.Auth, target) })
}

// Probe verifies method selection and optional authentication, then closes the
// connection without sending CONNECT, resolving a target, or testing Internet
// reachability. It is suitable only for local SOCKS service readiness.
func (d Dialer) Probe(ctx context.Context) error {
	c, err := d.open(ctx, func(c io.ReadWriter) error { return greet(c, d.Auth) })
	if err != nil {
		return err
	}
	return c.Close()
}

func (d Dialer) open(ctx context.Context, handshake func(io.ReadWriter) error) (net.Conn, error) {
	if err := d.Auth.Validate(); err != nil {
		return nil, err
	}
	host, port, err := net.SplitHostPort(d.Address)
	n, portErr := strconv.Atoi(port)
	if err != nil || host == "" || portErr != nil || n < 1 || n > 65535 {
		return nil, errors.New("invalid SOCKS5 backend address")
	}
	timeout := d.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	forward := d.Forward
	if forward == nil {
		forward = &net.Dialer{}
	}
	c, err := forward.DialContext(ctx, "tcp", d.Address)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("SOCKS5 backend connection failed")
	}
	ok := false
	defer func() {
		if !ok {
			c.Close()
		}
	}()
	deadline, _ := ctx.Deadline()
	if err := c.SetDeadline(deadline); err != nil {
		return nil, err
	}
	// Synchronise the callback before clearing deadlines/returning the connection.
	// Otherwise cancellation racing with success could close a returned socket.
	finished := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { c.Close(); close(finished) })
	joined := false
	join := func() bool {
		if joined {
			return true
		}
		joined = true
		stopped := stop()
		if !stopped {
			<-finished
		}
		return stopped
	}
	defer join()
	if err := handshake(c); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if !join() {
		return nil, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := c.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	ok = true
	return c, nil
}

func greet(c io.ReadWriter, auth Credentials) error {
	method := byte(0)
	if auth.Enabled() {
		method = 2
	}
	if err := writeAll(c, []byte{5, 1, method}); err != nil {
		return err
	}
	var reply [2]byte
	if _, err := io.ReadFull(c, reply[:]); err != nil {
		return err
	}
	// Offer exactly one method, so a backend cannot silently downgrade auth.
	if reply[0] != 5 || reply[1] != method {
		return ErrAuth
	}
	if method == 2 {
		b := []byte{1, byte(len(auth.Username))}
		b = append(b, auth.Username...)
		b = append(b, byte(len(auth.Password)))
		b = append(b, auth.Password...)
		if err := writeAll(c, b); err != nil {
			return err
		}
		if _, err := io.ReadFull(c, reply[:]); err != nil {
			return err
		}
		if reply[0] != 1 || reply[1] != 0 {
			return ErrAuth
		}
	}
	return nil
}

func negotiate(c io.ReadWriter, auth Credentials, target []byte) error {
	if err := greet(c, auth); err != nil {
		return err
	}
	if err := writeAll(c, append([]byte{5, 1, 0}, target...)); err != nil {
		return err
	}
	var header [4]byte
	if _, err := io.ReadFull(c, header[:]); err != nil {
		return err
	}
	if header[0] != 5 || header[2] != 0 {
		return ErrProtocol
	}
	if header[1] != 0 {
		return ReplyError(header[1])
	}
	_, err := readAddress(c, header[3], true)
	return err
}
