// Package core implements dependency-free configuration and traffic policy.
package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
)

// Config describes the implemented stream engine. Packet interception, DNS and
// proxy-backend orchestration are separate integrations, not implicit features.
type Config struct {
	Version  int       `json:"version"`
	Profiles []Profile `json:"profiles"`
}

type Profile struct {
	Name     string     `json:"name"`
	Filter   FilterSpec `json:"filter"`
	Fragment FragConfig `json:"fragment"`
	Obfs     ObfsConfig `json:"obfs"`
}

type FilterSpec struct {
	IPv4     bool     `json:"ipv4,omitempty"`
	IPv6     bool     `json:"ipv6,omitempty"`
	TCPPorts []int    `json:"tcp_ports,omitempty"`
	UDPPorts []int    `json:"udp_ports,omitempty"`
	L7       []string `json:"l7,omitempty"`
	Hosts    []string `json:"hosts,omitempty"`
	HostsEx  []string `json:"hosts_exclude,omitempty"`
	IPSets   []string `json:"ipsets,omitempty"`
	IPSetsEx []string `json:"ipsets_exclude,omitempty"`
}

type FragConfig struct {
	Enable bool   `json:"enable"`
	Mode   string `json:"mode,omitempty"` // split (writes) or tlsrec (TLS records)
	Pos    string `json:"pos,omitempty"`  // abs, sni, sni_mid, sni_end, host
	Offset int    `json:"offset,omitempty"`
}

type ObfsConfig struct {
	HostCase bool `json:"host_case"`
	DomCase  bool `json:"dom_case"`
}

type Conn struct {
	Host string
	IP   netip.Addr
	Port int
	L4   string
	L7   string
}

func Load(r io.Reader) (*Config, error) {
	data, err := io.ReadAll(io.LimitReader(r, (1<<20)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > 1<<20 {
		return nil, fmt.Errorf("config exceeds 1 MiB")
	}
	var c Config
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return nil, err
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("config must contain exactly one JSON object")
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) Validate() error {
	if c.Version != 1 {
		return fmt.Errorf("unsupported config version %d", c.Version)
	}
	names := map[string]bool{}
	for _, p := range c.Profiles {
		if p.Name == "" || names[p.Name] {
			return fmt.Errorf("profile names must be nonempty and unique: %q", p.Name)
		}
		names[p.Name] = true
		if err := p.Validate(); err != nil {
			return fmt.Errorf("profile %q: %w", p.Name, err)
		}
	}
	return nil
}

func (p Profile) Validate() error {
	for _, ports := range [][]int{p.Filter.TCPPorts, p.Filter.UDPPorts} {
		for _, port := range ports {
			if port < 1 || port > 65535 {
				return fmt.Errorf("invalid port %d", port)
			}
		}
	}
	for _, proto := range p.Filter.L7 {
		switch proto {
		case "tls", "http", "other":
		default:
			return fmt.Errorf("unsupported L7 %q", proto)
		}
	}
	for _, list := range [][]string{p.Filter.IPSets, p.Filter.IPSetsEx} {
		for _, s := range list {
			if _, err := netip.ParsePrefix(s); err != nil {
				return fmt.Errorf("invalid CIDR %q", s)
			}
		}
	}
	for _, list := range [][]string{p.Filter.Hosts, p.Filter.HostsEx} {
		for _, s := range list {
			if s == "" {
				return fmt.Errorf("empty host pattern")
			}
		}
	}
	if p.Fragment.Enable {
		switch p.Fragment.Mode {
		case "split", "tlsrec":
		default:
			return fmt.Errorf("unsupported stream fragment mode %q", p.Fragment.Mode)
		}
		switch p.Fragment.Pos {
		case "abs", "sni", "sni_mid", "sni_end", "host":
		default:
			return fmt.Errorf("unknown split position %q", p.Fragment.Pos)
		}
		if p.Fragment.Pos == "abs" && p.Fragment.Offset <= 0 {
			return fmt.Errorf("absolute split offset must be positive")
		}
		if p.Fragment.Offset < -65535 || p.Fragment.Offset > 65535 {
			return fmt.Errorf("split offset out of range")
		}
	}
	return nil
}
