// Package platform defines the boundary for privileged packet drivers.
// No native driver is shipped yet. Stream relay mode needs no such driver.
package platform

import (
	"context"
	"errors"
	"fmt"
	"runtime"
)

var ErrUnavailable = errors.New("native packet interception is not implemented")

type Packet struct {
	Data     []byte // owned by receiver until the next Receive; copy before retaining
	Outbound bool
	Token    any // opaque adapter metadata; never serialised
}

type Verdict uint8

const (
	Pass Verdict = iota
	Drop
	Replace
)

// Adapter implementations must prevent injection loops, preserve packet
// metadata, handle cancellation and define checksum-offload behaviour.
type Adapter interface {
	Receive(context.Context) (Packet, error)
	Apply(context.Context, Packet, Verdict, [][]byte) error
	Close() error
}

// Open is deliberately fail-closed instead of claiming NFQueue/WinDivert/TUN
// support based solely on runtime.GOOS or a successful cross-compilation.
func Open() (Adapter, error) {
	return nil, fmt.Errorf("%s: %w", runtime.GOOS, ErrUnavailable)
}
