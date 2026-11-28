package relay

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

var ErrLoop = errors.New("refusing connection to this listener")

// guardedDialer resolves once and dials the resulting IP literal, so local
// aliases/DNS rebinding cannot bypass the same-listener check between check/dial.
// This is loop prevention, not an ACL against private networks or other proxies.
type guardedDialer struct{ listener net.Addr }

func (d guardedDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" {
		return nil, errors.New("only TCP is supported")
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		ips = []netip.Addr{ip}
	} else {
		ips, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
	}
	if len(ips) == 0 {
		return nil, errors.New("destination has no addresses")
	}
	// Reject the entire resolution if any answer points back at our listener.
	for _, ip := range ips {
		if loops(d.listener, ip, port) {
			return nil, ErrLoop
		}
	}
	var last error
	for _, ip := range ips {
		c, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
		if err == nil {
			return c, nil
		}
		last = err
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, last
}

func loops(listener net.Addr, ip netip.Addr, port string) bool {
	l, ok := listener.(*net.TCPAddr)
	n, err := strconv.Atoi(port)
	if !ok || err != nil || l.Port != n {
		return false
	}
	lip, ok := netip.AddrFromSlice(l.IP)
	if !ok {
		return false
	}
	ip = ip.WithZone("").Unmap()
	lip = lip.WithZone("").Unmap()
	if ip.IsUnspecified() {
		return true
	}
	if !lip.IsUnspecified() {
		return ip == lip
	}
	if ip.IsLoopback() {
		return true
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return true
	} // conservative on lookup failure
	for _, a := range addrs {
		prefix, err := netip.ParsePrefix(a.String())
		if err == nil && prefix.Addr().Unmap() == ip {
			return true
		}
	}
	return false
}

// remoteLoop checks only names/literals that can be identified without resolving
// the target locally. Remote backend aliases cannot be exhaustively checked.
func remoteLoop(listener net.Addr, address string) bool {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return loops(listener, ip, port)
	}
	if strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
		return loops(listener, netip.MustParseAddr("127.0.0.1"), port) || loops(listener, netip.IPv6Loopback(), port)
	}
	return false
}
