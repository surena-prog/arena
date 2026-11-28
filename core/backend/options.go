// Package backend supervises an explicitly configured, trusted xray/sing-box
// executable. It never downloads binaries, generates node credentials, or falls
// back to a direct connection. Native configs remain backend-owned schemas.
package backend

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"dpi-core/core/socks5"
)

type Kind string

const (
	Xray    Kind = "xray"
	SingBox Kind = "sing-box"
)

// Options are immutable after Start. Use an absolute executable path and an
// existing strict JSON config with a SOCKS inbound at Address. The manager
// snapshots only the main JSON file; referenced assets remain caller-owned.
type Options struct {
	Kind           Kind
	Executable     string
	ConfigPath     string
	Address        string // loopback IP literal with nonzero port; no DNS ambiguity
	Auth           socks5.Credentials
	StartupTimeout time.Duration // total version/check/start/readiness budget
	CommandTimeout time.Duration // each short-lived version/check command
	StopTimeout    time.Duration // grace before forced termination
}

var (
	ErrOptions      = errors.New("invalid managed backend options")
	ErrConfig       = errors.New("backend config must be a readable JSON object of at most 4 MiB")
	ErrVersion      = errors.New("backend version check failed or returned an unrecognised version")
	ErrValidation   = errors.New("backend rejected its native config; run its config check privately for details")
	ErrEndpointBusy = errors.New("managed backend endpoint is already occupied or unavailable")
	ErrStartup      = errors.New("backend did not become SOCKS5-ready before the startup deadline")
	ErrExited       = errors.New("managed backend exited")
	ErrCleanup      = errors.New("private backend config cleanup failed")
)

// Validate checks paths, endpoint and timeout metadata without executing the
// backend or opening its native config. Start performs the native validation.
func (o Options) Validate() error { _, err := o.normalise(); return err }

func (o Options) normalise() (Options, error) {
	if o.Kind != Xray && o.Kind != SingBox {
		return o, ErrOptions
	}
	if !filepath.IsAbs(o.Executable) {
		return o, ErrOptions
	}
	exe, err := filepath.EvalSymlinks(o.Executable)
	if err != nil {
		return o, ErrOptions
	}
	info, err := os.Stat(exe)
	if err != nil || !info.Mode().IsRegular() {
		return o, ErrOptions
	}
	o.Executable = exe
	if o.ConfigPath == "" {
		return o, ErrOptions
	}
	o.ConfigPath, err = filepath.Abs(o.ConfigPath)
	if err != nil {
		return o, ErrOptions
	}
	host, port, err := net.SplitHostPort(o.Address)
	ip, ipErr := netip.ParseAddr(host)
	n, portErr := strconv.Atoi(port)
	if err != nil || ipErr != nil || ip.Zone() != "" || !ip.IsLoopback() || portErr != nil || n < 1 || n > 65535 {
		return o, ErrOptions
	}
	o.Address = net.JoinHostPort(ip.Unmap().String(), strconv.Itoa(n))
	if err := o.Auth.Validate(); err != nil {
		return o, ErrOptions
	}
	if o.StartupTimeout < 0 || o.CommandTimeout < 0 || o.StopTimeout < 0 {
		return o, ErrOptions
	}
	if o.StartupTimeout == 0 {
		o.StartupTimeout = 15 * time.Second
	}
	if o.CommandTimeout == 0 {
		o.CommandTimeout = 5 * time.Second
	}
	if o.StopTimeout == 0 {
		o.StopTimeout = 2 * time.Second
	}
	return o, nil
}

func snapshot(path string) (dir, file string, err error) {
	// Reject obvious special files before opening; the configuration directory is
	// trusted. This is not an isolation boundary against same-user filesystem races.
	st, e := os.Stat(path)
	if e != nil || !st.Mode().IsRegular() {
		return "", "", ErrConfig
	}
	f, e := os.Open(path)
	if e != nil {
		return "", "", ErrConfig
	}
	data, e := io.ReadAll(io.LimitReader(f, (4<<20)+1))
	f.Close()
	if e != nil || len(data) > 4<<20 {
		return "", "", ErrConfig
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 || data[0] != '{' || !json.Valid(data) {
		return "", "", ErrConfig
	}
	dir, e = os.MkdirTemp("", "zed-backend-")
	if e != nil {
		return "", "", errors.New("cannot create private backend config snapshot")
	}
	file = filepath.Join(dir, "config.json")
	if e = os.WriteFile(file, data, 0600); e != nil {
		os.RemoveAll(dir)
		return "", "", errors.New("cannot write private backend config snapshot")
	}
	return dir, file, nil
}

func (k Kind) args(action, config string) []string {
	switch action {
	case "version":
		return []string{"version"}
	case "check":
		if k == Xray {
			return []string{"run", "-test", "-config", config}
		}
		return []string{"check", "-c", config}
	default:
		if k == Xray {
			return []string{"run", "-config", config}
		}
		return []string{"run", "-c", config}
	}
}

// Do not pass Zed's own inbound/backend passwords to a subprocess that doesn't
// need them. Native backend credentials belong in the private native config.
func childEnv() []string {
	var env []string
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		name = strings.ToUpper(name)
		if strings.HasPrefix(name, "ZED_SOCKS_") || strings.HasPrefix(name, "ZED_BACKEND_") {
			continue
		}
		env = append(env, entry)
	}
	return env
}
