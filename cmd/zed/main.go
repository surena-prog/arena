// zed provides offline inspection, a TCP relay and a SOCKS5 CONNECT proxy.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"dpi-core/core"
	"dpi-core/core/backend"
	"dpi-core/core/engine"
	"dpi-core/core/platform"
	"dpi-core/core/relay"
	"dpi-core/core/socks5"
)

// Set by the packaging script through -ldflags; plain go builds stay "dev".
var (
	version     = "dev"
	commit      = "unknown"
	buildDate   = "unknown"
	sourceState = "unknown"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "zed:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: zed init | check -config file | inspect -input file | relay -upstream host:port [-listen 127.0.0.1:8080] [-config file] | socks [-listen 127.0.0.1:1080] [-auth] [-via host:port] | version | capabilities")
	}
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	f.SetOutput(out)
	config := f.String("config", "", "JSON config (otherwise experimental defaults)")
	input := f.String("input", "", "raw first-flight file")
	listen := f.String("listen", "", "listen address (relay: 127.0.0.1:8080; socks: 127.0.0.1:1080)")
	upstream := f.String("upstream", "", "fixed upstream host:port")
	auth := f.Bool("auth", false, "require ZED_SOCKS_USER and ZED_SOCKS_PASSWORD (SOCKS only)")
	allowRemote := f.Bool("allow-remote", false, "allow non-loopback SOCKS listener (requires -auth)")
	via := f.String("via", "", "existing SOCKS5 backend address; no direct fallback")
	viaAuth := f.Bool("via-auth", false, "use ZED_BACKEND_USER and ZED_BACKEND_PASSWORD")
	kind := f.String("backend", "", "managed backend kind: xray or sing-box (requires -via)")
	backendBin := f.String("backend-bin", "", "absolute path to trusted backend executable")
	backendConfig := f.String("backend-config", "", "native backend JSON config (not Zed config)")
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return fmt.Errorf("unexpected arguments")
	}
	if *kind == "" && (*backendBin != "" || *backendConfig != "") {
		return fmt.Errorf("-backend-bin and -backend-config require -backend")
	}
	if *kind != "" {
		if args[0] != "socks" && args[0] != "relay" {
			return fmt.Errorf("-backend requires socks or relay mode")
		}
		if (*kind != "xray" && *kind != "sing-box") || *backendBin == "" || *backendConfig == "" || *via == "" {
			return fmt.Errorf("managed mode requires -backend xray|sing-box, -backend-bin, -backend-config and -via")
		}
	}
	if *viaAuth && *via == "" {
		return fmt.Errorf("-via-auth requires -via")
	}
	if args[0] != "socks" && (*auth || *allowRemote) {
		return fmt.Errorf("-auth and -allow-remote require socks mode")
	}
	if args[0] != "socks" && args[0] != "relay" && (*via != "" || *listen != "") {
		return fmt.Errorf("-via and -listen require relay or socks mode")
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	cfg := core.DefaultConfig()
	if *config != "" {
		file, err := os.Open(*config)
		if err != nil {
			return err
		}
		cfg, err = core.Load(file)
		file.Close()
		if err != nil {
			return err
		}
	}
	switch args[0] {
	case "version":
		return enc.Encode(map[string]string{"version": version, "commit": commit, "built_at": buildDate, "source_state": sourceState, "go": runtime.Version(), "os": runtime.GOOS, "arch": runtime.GOARCH})
	case "init":
		return enc.Encode(cfg)
	case "check":
		if err := cfg.Validate(); err != nil {
			return err
		}
		_, err := fmt.Fprintln(out, "configuration valid (stream engine only)")
		return err
	case "capabilities":
		_, err := platform.Open()
		return enc.Encode(map[string]any{"stream": []string{"http-host-case", "split-writes", "tls-record-fragmentation"}, "offline_packet": []string{"ipv4-tcp-split", "ipv6-tcp-split", "low-ttl-bad-checksum-decoy"}, "native_adapter": err.Error(), "socks5_connect": true, "socks5_backend": true, "backend_process_management": true, "backend_config_generation": false, "warp": false, "quic": false, "field_tested_iran": false})
	case "inspect":
		file, err := os.Open(*input)
		if err != nil {
			return err
		}
		defer file.Close()
		b, err := io.ReadAll(io.LimitReader(file, engine.MaxFirstFlight+1))
		if err != nil {
			return err
		}
		info, err := engine.Inspect(b)
		if err != nil {
			return err
		}
		return enc.Encode(info)
	case "relay", "socks":
		isSOCKS := args[0] == "socks"
		if !isSOCKS && *upstream == "" {
			return fmt.Errorf("-upstream is required")
		}
		if isSOCKS && *upstream != "" {
			return fmt.Errorf("socks mode does not accept -upstream")
		}
		if *listen == "" {
			if isSOCKS {
				*listen = "127.0.0.1:1080"
			} else {
				*listen = "127.0.0.1:8080"
			}
		}
		server := relay.Server{Config: *cfg, Upstream: *upstream, SOCKS5: isSOCKS, AllowRemote: *allowRemote, HandshakeTimeout: 10 * time.Second, FirstFlightTimeout: 5 * time.Second, IdleTimeout: 2 * time.Minute, MaxConnections: 128}
		if *auth {
			var err error
			server.Auth, err = envCredentials("ZED_SOCKS")
			if err != nil {
				return err
			}
		}
		if *via != "" {
			backend := socks5.Dialer{Address: *via}
			if *viaAuth {
				var err error
				backend.Auth, err = envCredentials("ZED_BACKEND")
				if err != nil {
					return err
				}
			}
			server.Backend = &backend
		}
		var managed *backend.Options
		if *kind != "" {
			options := backend.Options{Kind: backend.Kind(*kind), Executable: *backendBin, ConfigPath: *backendConfig, Address: *via, Auth: server.Backend.Auth}
			if err := options.Validate(); err != nil {
				return err
			}
			managed = &options
		}
		l, err := net.Listen("tcp", *listen)
		if err != nil {
			return err
		}
		defer l.Close()
		if err := server.Validate(l.Addr()); err != nil {
			return err
		}
		// Reserving the frontend first also makes a managed backend endpoint pointing
		// at this listener fail the manager's endpoint-availability check.
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		route := "direct"
		if *via != "" {
			route = "SOCKS5 backend"
		}
		serve := func(serviceCtx context.Context) error {
			fmt.Fprintf(out, "%s listening on %s (%s; experimental; TCP only)\n", args[0], l.Addr(), route)
			return server.Serve(serviceCtx, l)
		}
		if managed != nil {
			err = backend.Run(ctx, *managed, serve)
			if ctx.Err() != nil && !errors.Is(err, backend.ErrCleanup) && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
				return nil
			}
			return err
		}
		return serve(ctx)
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

// Read secrets from the environment rather than command-line arguments, which
// commonly appear in shell histories and process listings. Environment values
// are still sensitive to same-user/privileged process inspection.
func envCredentials(prefix string) (socks5.Credentials, error) {
	c := socks5.Credentials{Username: os.Getenv(prefix + "_USER"), Password: os.Getenv(prefix + "_PASSWORD")}
	if !c.Enabled() {
		return c, fmt.Errorf("%s_USER and %s_PASSWORD are required", prefix, prefix)
	}
	if err := c.Validate(); err != nil {
		return socks5.Credentials{}, fmt.Errorf("invalid %s credentials (both must contain 1..255 bytes)", prefix)
	}
	return c, nil
}
