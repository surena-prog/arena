package core

import (
	"fmt"
	"strconv"
	"strings"
)

// DefaultConfig is an experimental starting point, NOT a field-tested Iran
// preset. It enables no decoys, UDP manipulation, interception or DNS changes.
func DefaultConfig() *Config {
	return &Config{Version: 1, Profiles: []Profile{
		{Name: "http-split", Filter: FilterSpec{TCPPorts: []int{80}, L7: []string{"http"}}, Fragment: FragConfig{Enable: true, Mode: "split", Pos: "sni_mid"}, Obfs: ObfsConfig{HostCase: true}},
		{Name: "tls-record", Filter: FilterSpec{TCPPorts: []int{443}, L7: []string{"tls"}}, Fragment: FragConfig{Enable: true, Mode: "tlsrec", Pos: "sni_mid"}},
	}}
}

// ParseStrategySpec accepts a small explicit subset of reference-style syntax:
// split(sni+1), tlsrec(sni_mid), http_case, dom_case. Multiple fragment
// operations are rejected rather than silently losing their order. Packet-only
// operations (fake, disorder, OOB) are intentionally not stream operations.
func ParseStrategySpec(spec string) (Profile, error) {
	p := Profile{}
	if strings.TrimSpace(spec) == "" {
		return p, fmt.Errorf("empty strategy")
	}
	for _, raw := range strings.Split(spec, ",") {
		op := strings.TrimSpace(raw)
		if op == "http_case" {
			p.Obfs.HostCase = true
			continue
		}
		if op == "dom_case" {
			p.Obfs.DomCase = true
			continue
		}
		i := strings.IndexByte(op, '(')
		if i < 0 || !strings.HasSuffix(op, ")") || strings.Count(op, "(") != 1 || strings.Count(op, ")") != 1 {
			return Profile{}, fmt.Errorf("invalid operation %q", op)
		}
		mode := op[:i]
		if mode != "split" && mode != "tlsrec" {
			return Profile{}, fmt.Errorf("unsupported operation %q", mode)
		}
		if p.Fragment.Enable {
			return Profile{}, fmt.Errorf("only one fragment operation is supported")
		}
		arg := strings.TrimSpace(op[i+1 : len(op)-1])
		pos := arg
		offset := 0
		if n, err := strconv.Atoi(arg); err == nil {
			pos = "abs"
			offset = n
		} else if j := strings.IndexAny(arg, "+-"); j >= 0 {
			n, err := strconv.Atoi(arg[j:])
			if err != nil {
				return Profile{}, fmt.Errorf("invalid offset %q", arg)
			}
			pos = arg[:j]
			offset = n
		}
		p.Fragment = FragConfig{Enable: true, Mode: mode, Pos: pos, Offset: offset}
	}
	if err := p.Validate(); err != nil {
		return Profile{}, err
	}
	return p, nil
}
