package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"dpi-core/core"
)

func TestCommands(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"init"}, &out); err != nil {
		t.Fatal(err)
	}
	if _, err := core.Load(bytes.NewReader(out.Bytes())); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(config, out.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := run([]string{"check", "-config", config}, &out); err != nil || !strings.Contains(out.String(), "valid") {
		t.Fatal(out.String(), err)
	}
	out.Reset()
	if err := run([]string{"capabilities"}, &out); err != nil || !strings.Contains(out.String(), `"quic": false`) {
		t.Fatal(out.String(), err)
	}
	input := filepath.Join(t.TempDir(), "request.bin")
	if err := os.WriteFile(input, []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := run([]string{"inspect", "-input", input}, &out); err != nil || !strings.Contains(out.String(), "example.com") {
		t.Fatal(out.String(), err)
	}
	for _, args := range [][]string{nil, {"unknown"}, {"relay"}, {"check", "extra"}, {"check", "-config", "missing.json"}, {"inspect", "-input", "missing.bin"}} {
		if err := run(args, &out); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
}

func TestProxyFlagsAndCredentials(t *testing.T) {
	var out bytes.Buffer
	t.Setenv("ZED_SOCKS_USER", "")
	t.Setenv("ZED_SOCKS_PASSWORD", "")
	for _, args := range [][]string{
		{"socks", "-auth"},
		{"socks", "-via-auth"},
		{"socks", "-upstream", "example.com:443"},
		{"relay", "-upstream", "example.com:443", "-auth"},
		{"init", "-via", "127.0.0.1:1080"},
		{"socks", "-listen", "0.0.0.0:0"},
		{"socks", "-listen", "0.0.0.0:0", "-allow-remote"},
		{"socks", "-listen", "127.0.0.1:0", "-via", "bad"},
	} {
		if err := run(args, &out); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
	t.Setenv("ZED_SOCKS_USER", "test")
	t.Setenv("ZED_SOCKS_PASSWORD", "a-sensitive-secret")
	c, err := envCredentials("ZED_SOCKS")
	if err != nil || c.Username != "test" {
		t.Fatal(err)
	}
	t.Setenv("ZED_SOCKS_USER", "")
	_, err = envCredentials("ZED_SOCKS")
	if err == nil || strings.Contains(err.Error(), "a-sensitive-secret") {
		t.Fatal("credential validation/leak")
	}
}

func TestManagedBackendFlags(t *testing.T) {
	var out bytes.Buffer
	for _, args := range [][]string{
		{"socks", "-backend-bin", "/missing/xray"},
		{"socks", "-backend-config", "native.json"},
		{"socks", "-backend", "other", "-backend-bin", "/missing", "-backend-config", "native.json", "-via", "127.0.0.1:1081"},
		{"socks", "-backend", "xray"},
		{"socks", "-backend", "sing-box", "-backend-bin", "/missing", "-backend-config", "native.json"},
		{"init", "-backend", "xray"},
		{"socks", "-backend", "xray", "-backend-bin", "xray", "-backend-config", "native.json", "-via", "127.0.0.1:1081"},
	} {
		if err := run(args, &out); err == nil {
			t.Fatalf("accepted invalid managed flags %v", args)
		}
	}
	out.Reset()
	if err := run([]string{"capabilities"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"backend_process_management": true`) || !strings.Contains(out.String(), `"backend_config_generation": false`) {
		t.Fatal(out.String())
	}
}

func TestVersion(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"version"}, &out); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"version", "commit", "built_at", "go", "os", "arch", "source_state"} {
		if !strings.Contains(out.String(), `"`+key+`":`) {
			t.Fatalf("missing %s: %s", key, out.String())
		}
	}
}
