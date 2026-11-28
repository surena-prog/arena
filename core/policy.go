package core

import (
	"net/netip"
	"strings"
)

func normalizeHost(s string) string {
	return strings.TrimSuffix(strings.ToLower(s), ".")
}

// Plain host patterns include subdomains at a label boundary; *.example.com
// requires at least one subdomain. Exclusions always win within a profile.
func hostMatches(host, pattern string) bool {
	host = normalizeHost(host)
	pattern = normalizeHost(pattern)
	if pattern == "*" {
		return host != ""
	}
	if strings.HasPrefix(pattern, "*.") {
		return strings.HasSuffix(host, pattern[1:])
	}
	pattern = strings.TrimPrefix(pattern, ".")
	return host == pattern || strings.HasSuffix(host, "."+pattern)
}

func inHosts(host string, list []string) bool {
	for _, p := range list {
		if hostMatches(host, p) {
			return true
		}
	}
	return false
}

func inPrefixes(ip netip.Addr, list []string) bool {
	for _, s := range list {
		p, err := netip.ParsePrefix(s)
		if err == nil && p.Contains(ip.Unmap()) {
			return true
		}
	}
	return false
}

func (p Profile) Match(c Conn) bool {
	f := p.Filter
	if f.IPv4 || f.IPv6 {
		if !c.IP.IsValid() {
			return false
		}
		if c.IP.Unmap().Is4() && !f.IPv4 || c.IP.Unmap().Is6() && !f.IPv6 {
			return false
		}
	}
	if inHosts(c.Host, f.HostsEx) || len(f.Hosts) > 0 && !inHosts(c.Host, f.Hosts) {
		return false
	}
	if inPrefixes(c.IP, f.IPSetsEx) || len(f.IPSets) > 0 && !inPrefixes(c.IP, f.IPSets) {
		return false
	}
	if len(f.TCPPorts) > 0 || len(f.UDPPorts) > 0 {
		var ports []int
		switch c.L4 {
		case "tcp":
			ports = f.TCPPorts
		case "udp":
			ports = f.UDPPorts
		default:
			return false
		}
		found := false
		for _, port := range ports {
			if c.Port == port {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if len(f.L7) > 0 {
		found := false
		for _, proto := range f.L7 {
			if c.L7 == proto {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// SelectProfile is first-match-wins. Unmatched traffic is never forced through
// another profile: nil means pass through unchanged.
func (cfg *Config) SelectProfile(c Conn) *Profile {
	for i := range cfg.Profiles {
		if cfg.Profiles[i].Match(c) {
			return &cfg.Profiles[i]
		}
	}
	return nil
}
