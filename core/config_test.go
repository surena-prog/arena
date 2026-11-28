package core

import (
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestPolicy(t *testing.T) {
	p := Profile{Name: "test", Filter: FilterSpec{IPv4: true, TCPPorts: []int{443}, Hosts: []string{"example.com"}, HostsEx: []string{"private.example.com"}, IPSets: []string{"203.0.113.0/24"}, L7: []string{"tls"}}}
	base := Conn{Host: "WWW.Example.COM.", IP: netip.MustParseAddr("203.0.113.2"), Port: 443, L4: "tcp", L7: "tls"}
	if !p.Match(base) {
		t.Fatal("expected matching subdomain")
	}
	tests := []Conn{base, base, base, base, base, base}
	tests[0].L4 = "udp"
	tests[1].Port = 80
	tests[2].Host = "badexample.com"
	tests[3].Host = "private.example.com"
	tests[4].IP = netip.MustParseAddr("::1")
	tests[5].L7 = "other"
	for _, c := range tests {
		if p.Match(c) {
			t.Errorf("unexpected match %+v", c)
		}
	}
	cfg := Config{Version: 1, Profiles: []Profile{p}}
	if cfg.SelectProfile(tests[0]) != nil {
		t.Fatal("unmatched traffic must pass through")
	}
	if hostMatches("example.com", "*.example.com") {
		t.Fatal("wildcard must require subdomain")
	}
	if !hostMatches("a.example.com", "*.example.com") {
		t.Fatal("wildcard subdomain")
	}
}

func TestStrategies(t *testing.T) {
	for _, s := range []string{"split(sni+1),http_case", "tlsrec(sni_mid-2)", "split(3)", "dom_case"} {
		if _, err := ParseStrategySpec(s); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	p, err := ParseStrategySpec("split(sni+1)")
	if err != nil || p.Fragment.Pos != "sni" || p.Fragment.Offset != 1 {
		t.Fatalf("offset %+v %v", p, err)
	}
	for _, s := range []string{"", "fake(ttl=4)", "split(sni),split(1)", "split(sni++)", "tlsrec()", "split(0)", "split(sni),", "split(sni))", "disorder(sni)"} {
		if _, err := ParseStrategySpec(s); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}

func TestConfig(t *testing.T) {
	if err := DefaultConfig().Validate(); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`{"version":2}`, `{"version":1,"typo":true}`, `{"version":1} {}`, `{"version":1,"profiles":[{"name":"x","filter":{"tcp_ports":[-1]}}]}`, `{"version":1,"profiles":[{"name":"x","filter":{"ipsets":["invalid"]}}]}`} {
		if _, err := Load(strings.NewReader(s)); err == nil {
			t.Errorf("accepted %s", s)
		}
	}
}

func TestOversizedConfig(t *testing.T) {
	if _, err := Load(strings.NewReader(`{"version":1}` + strings.Repeat(" ", 1<<20))); err == nil {
		t.Fatal("oversized config accepted")
	}
}

func TestPackagedExampleMatchesDefaults(t *testing.T) {
	f, err := os.Open("../examples/zed-config.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	cfg, err := Load(f)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg, DefaultConfig()) {
		t.Fatal("examples/zed-config.json is stale; regenerate with go run ./cmd/zed init")
	}
}
