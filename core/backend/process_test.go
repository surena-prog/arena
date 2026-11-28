package backend

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"dpi-core/core"
	"dpi-core/core/relay"
	"dpi-core/core/socks5"
)

// The test binary acts as a deterministic fake native backend. These are process
// integration tests, NOT a claim of testing a downloaded xray/sing-box release.
func TestMain(m *testing.M) {
	if os.Getenv("TEST_ZED_BACKEND_HELPER") == "1" {
		os.Exit(helper())
	}
	os.Exit(m.Run())
}

type helperConfig struct {
	Address    string             `json:"address"`
	Mode       string             `json:"mode"`
	Auth       socks5.Credentials `json:"auth"`
	IgnoreTerm bool               `json:"ignore_term"`
}
type invocation struct {
	Args      []string
	Dir       string
	Snapshot  string
	SecretEnv bool
}

func helper() int {
	args := os.Args[1:]
	cwd, _ := os.Getwd()
	record := invocation{Args: args, Dir: cwd, SecretEnv: os.Getenv("ZED_SOCKS_PASSWORD") != "" || os.Getenv("ZED_BACKEND_PASSWORD") != ""}
	for i, a := range args {
		if (a == "-c" || a == "-config") && i+1 < len(args) {
			record.Snapshot = args[i+1]
		}
	}
	if path := os.Getenv("TEST_ZED_BACKEND_RECORD"); path != "" {
		b, _ := json.Marshal(record)
		b = append(b, '\n')
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0600)
		if err != nil {
			return 90
		}
		_, _ = f.Write(b)
		f.Close()
	}
	// This string must never reach public errors or logs.
	fmt.Fprintln(os.Stderr, "native-credential-DO-NOT-LOG")
	if len(args) == 1 && args[0] == "version" {
		switch os.Getenv("TEST_ZED_BACKEND_VERSION") {
		case "invalid":
			fmt.Println("secret invalid native output")
			return 0
		case "hang":
			time.Sleep(time.Minute)
			return 0
		case "huge":
			fmt.Println(strings.Repeat("x", 100000))
			return 0
		}
		if os.Getenv("TEST_ZED_BACKEND_KIND") == "sing-box" {
			fmt.Println("sing-box version 1.11.1")
		} else {
			fmt.Println("Xray 25.1.1 (test helper)")
		}
		return 0
	}
	b, err := os.ReadFile(record.Snapshot)
	if err != nil {
		return 91
	}
	var cfg helperConfig
	if json.Unmarshal(b, &cfg) != nil {
		return 92
	}
	check := len(args) > 0 && args[0] == "check"
	for _, a := range args {
		if a == "-test" {
			check = true
		}
	}
	if check {
		if cfg.Mode == "invalid" {
			fmt.Println("native-credential-DO-NOT-LOG")
			return 12
		}
		if cfg.Mode == "check-hang" {
			time.Sleep(time.Minute)
		}
		// Reject accidentally swapped command templates even though both test helper
		// modes understand their own arguments.
		if os.Getenv("TEST_ZED_BACKEND_KIND") == "sing-box" {
			if len(args) != 3 || args[0] != "check" || args[1] != "-c" {
				return 94
			}
		} else {
			if len(args) != 4 || args[0] != "run" || args[1] != "-test" || args[2] != "-config" {
				return 94
			}
		}
		return 0
	}
	if len(args) != 3 || args[0] != "run" {
		return 95
	}
	if cfg.Mode == "exit" {
		return 17
	}
	if cfg.IgnoreTerm {
		signal.Ignore(syscall.SIGTERM)
	}
	if cfg.Mode == "never-ready" {
		time.Sleep(time.Minute)
		return 0
	}
	if cfg.Mode == "exit-zero" {
		return 0
	}
	l, err := net.Listen("tcp", cfg.Address)
	if err != nil {
		return 93
	}
	defer l.Close()
	for {
		c, err := l.Accept()
		if err != nil {
			return 96
		}
		go func() {
			defer c.Close()
			c.SetDeadline(time.Now().Add(2 * time.Second))
			target, err := socks5.Request(c, cfg.Auth)
			if err != nil {
				return
			} // readiness probe ends after method/auth negotiation
			if target == "stop.invalid:1" {
				os.Exit(23)
			}
			if target == "echo.invalid:443" {
				if socks5.Reply(c, 0, nil) == nil {
					io.Copy(c, c)
				}
				return
			}
			_ = socks5.Reply(c, 4, nil)
		}()
	}
}

func freeAddress(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := l.Addr().String()
	l.Close()
	return address
}

func fixture(t *testing.T, kind Kind, cfg helperConfig) (Options, string) {
	t.Helper()
	t.Setenv("TEST_ZED_BACKEND_HELPER", "1")
	t.Setenv("TEST_ZED_BACKEND_KIND", string(kind))
	t.Setenv("TEST_ZED_BACKEND_VERSION", "")
	t.Setenv("GORACE", "atexit_sleep_ms=0")
	dir := t.TempDir()
	record := filepath.Join(dir, "invocations.jsonl")
	t.Setenv("TEST_ZED_BACKEND_RECORD", record)
	if cfg.Address == "" {
		cfg.Address = freeAddress(t)
	}
	data, _ := json.Marshal(cfg)
	path := filepath.Join(dir, "native.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return Options{Kind: kind, Executable: exe, ConfigPath: path, Address: cfg.Address, Auth: cfg.Auth, StartupTimeout: 10 * time.Second, CommandTimeout: 3 * time.Second, StopTimeout: 50 * time.Millisecond}, record
}

func records(t *testing.T, path string) []invocation {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var calls []invocation
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var call invocation
		if err := json.Unmarshal([]byte(line), &call); err != nil {
			t.Fatal(err)
		}
		calls = append(calls, call)
	}
	return calls
}

func wait(t *testing.T, p *Process) error {
	t.Helper()
	select {
	case <-p.Done():
		return p.Wait()
	case <-time.After(3 * time.Second):
		t.Fatal("backend did not stop")
		return nil
	}
}

func TestStartProbeAndCleanup(t *testing.T) {
	for _, kind := range []Kind{Xray, SingBox} {
		t.Run(string(kind), func(t *testing.T) {
			opts, record := fixture(t, kind, helperConfig{Auth: socks5.Credentials{Username: "u", Password: "p"}})
			t.Setenv("ZED_SOCKS_PASSWORD", "frontend-secret")
			t.Setenv("ZED_BACKEND_PASSWORD", "backend-secret")
			p, err := Start(context.Background(), opts)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { p.Close() })
			if p.Version() != "25.1.1" && p.Version() != "1.11.1" {
				t.Fatal(p.Version())
			}
			calls := records(t, record)
			if len(calls) != 3 {
				t.Fatalf("calls=%+v", calls)
			}
			path := calls[1].Snapshot
			if path == opts.ConfigPath || calls[2].Snapshot != path {
				t.Fatal("config snapshot not reused")
			}
			if calls[0].Dir != filepath.Dir(opts.ConfigPath) {
				t.Fatal("wrong asset working directory")
			}
			for _, c := range calls {
				if c.SecretEnv {
					t.Fatal("Zed credentials inherited by child")
				}
			}
			if !reflect.DeepEqual(calls[1].Args, kind.args("check", path)) || !reflect.DeepEqual(calls[2].Args, kind.args("run", path)) {
				t.Fatal("command matrix mismatch")
			}
			if runtime.GOOS != "windows" {
				st, err := os.Stat(path)
				if err != nil || st.Mode().Perm() != 0600 {
					t.Fatal("snapshot not private", err)
				}
				st, err = os.Stat(filepath.Dir(path))
				if err != nil || st.Mode().Perm() != 0700 {
					t.Fatal("snapshot directory not private", err)
				}
			}
			// Changing the caller's file after validation must not alter the run snapshot.
			if err := os.WriteFile(opts.ConfigPath, []byte(`{"changed":true}`), 0600); err != nil {
				t.Fatal(err)
			}
			b, err := os.ReadFile(path)
			if err != nil || strings.Contains(string(b), "changed") {
				t.Fatal("snapshot changed", err)
			}
			dialer := socks5.Dialer{Address: opts.Address, Auth: opts.Auth}
			c, err := dialer.DialContext(context.Background(), "tcp", "echo.invalid:443")
			if err != nil {
				t.Fatal(err)
			}
			c.SetDeadline(time.Now().Add(time.Second))
			if _, err := c.Write([]byte("ping")); err != nil {
				t.Fatal(err)
			}
			response := make([]byte, 4)
			if _, err := io.ReadFull(c, response); err != nil || string(response) != "ping" {
				t.Fatal(string(response), err)
			}
			c.Close()
			var wg sync.WaitGroup
			for i := 0; i < 4; i++ {
				wg.Add(1)
				go func() { defer wg.Done(); _ = p.Close() }()
			}
			wg.Wait()
			if err := wait(t, p); !errors.Is(err, ErrExited) {
				t.Fatal(err)
			}
			if _, err := os.Stat(filepath.Dir(path)); !os.IsNotExist(err) {
				t.Fatal("private snapshot leaked", err)
			}
			if l, err := net.Listen("tcp", opts.Address); err != nil {
				t.Fatal("backend listener leaked", err)
			} else {
				l.Close()
			}
		})
	}
}

func TestStartupFailuresAreSanitised(t *testing.T) {
	for _, tc := range []struct {
		mode string
		want error
	}{
		{"invalid", ErrValidation}, {"exit", ErrExited}, {"exit-zero", ErrExited}, {"never-ready", ErrStartup},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			opts, record := fixture(t, Xray, helperConfig{Mode: tc.mode})
			if tc.mode == "never-ready" {
				opts.StartupTimeout = 1500 * time.Millisecond
			}
			p, err := Start(context.Background(), opts)
			if p != nil || !errors.Is(err, tc.want) {
				t.Fatalf("p=%v err=%v", p, err)
			}
			if strings.Contains(err.Error(), "DO-NOT-LOG") {
				t.Fatal("native output leaked")
			}
			for _, c := range records(t, record) {
				if c.Snapshot != "" {
					if _, err := os.Stat(filepath.Dir(c.Snapshot)); !os.IsNotExist(err) {
						t.Fatal("failed startup snapshot leaked")
					}
				}
			}
		})
	}
}

func TestVersionFailures(t *testing.T) {
	for _, v := range []string{"invalid", "huge", "hang"} {
		t.Run(v, func(t *testing.T) {
			opts, _ := fixture(t, Xray, helperConfig{})
			t.Setenv("TEST_ZED_BACKEND_VERSION", v)
			opts.CommandTimeout = time.Second
			if p, err := Start(context.Background(), opts); p != nil || !errors.Is(err, ErrVersion) {
				t.Fatal(p, err)
			}
		})
	}
}

func TestBusyEndpointAndAuthentication(t *testing.T) {
	opts, _ := fixture(t, SingBox, helperConfig{})
	l, err := net.Listen("tcp", opts.Address)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := Start(context.Background(), opts); p != nil || !errors.Is(err, ErrEndpointBusy) {
		t.Fatal(p, err)
	}
	l.Close()
	// Wrong auth must not be interpreted as successful readiness.
	opts, record := fixture(t, SingBox, helperConfig{Auth: socks5.Credentials{Username: "actual", Password: "secret"}})
	opts.Auth = socks5.Credentials{Username: "wrong", Password: "wrong"}
	opts.StartupTimeout = 1500 * time.Millisecond
	if p, err := Start(context.Background(), opts); p != nil || !errors.Is(err, ErrStartup) {
		t.Fatal(p, err)
	}
	calls := records(t, record)
	path := calls[len(calls)-1].Snapshot
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("failed auth snapshot leaked")
	}
}

func TestCancellationAndForcedStop(t *testing.T) {
	opts, _ := fixture(t, Xray, helperConfig{IgnoreTerm: true})
	ctx, cancel := context.WithCancel(context.Background())
	p, err := Start(ctx, opts)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	cancel()
	if err := wait(t, p); !errors.Is(err, ErrExited) {
		t.Fatal(err)
	}
}

func TestRunCouplesServiceToBackend(t *testing.T) {
	opts, _ := fixture(t, Xray, helperConfig{})
	stopped := make(chan struct{})
	err := Run(context.Background(), opts, func(ctx context.Context) error {
		defer close(stopped)
		// The callback starts only after authenticated SOCKS readiness.
		c, err := (socks5.Dialer{Address: opts.Address}).DialContext(ctx, "tcp", "stop.invalid:1")
		if err == nil {
			c.Close()
		}
		<-ctx.Done()
		return nil
	})
	if !errors.Is(err, ErrExited) {
		t.Fatal(err)
	}
	select {
	case <-stopped:
	default:
		t.Fatal("frontend not joined")
	}
}

func TestRunStopsBackendWhenFrontendFails(t *testing.T) {
	opts, _ := fixture(t, SingBox, helperConfig{})
	sentinel := errors.New("test service error")
	if err := Run(context.Background(), opts, func(context.Context) error { return sentinel }); !errors.Is(err, sentinel) {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", opts.Address)
	if err != nil {
		t.Fatal("backend still running", err)
	}
	l.Close()
}

func TestRunParentCancellation(t *testing.T) {
	opts, _ := fixture(t, Xray, helperConfig{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	err := Run(ctx, opts, func(ctx context.Context) error { cancel(); <-ctx.Done(); return nil })
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestConfigAndOptions(t *testing.T) {
	opts, _ := fixture(t, Xray, helperConfig{})
	for _, data := range []string{"", `null`, `[]`, `{"a":1} {}`, strings.Repeat("x", (4<<20)+1)} {
		if err := os.WriteFile(opts.ConfigPath, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if p, err := Start(context.Background(), opts); p != nil || !errors.Is(err, ErrConfig) {
			t.Fatal(p, err)
		}
	}
	bad := []Options{opts, opts, opts, opts, opts, opts, opts}
	bad[0].Kind = "other"
	bad[1].Executable = "xray"
	bad[2].Address = "0.0.0.0:1081"
	bad[3].Address = "localhost:1081"
	bad[4].Address = "127.0.0.1:0"
	bad[5].Auth = socks5.Credentials{Username: "only"}
	bad[6].StopTimeout = -1
	for _, o := range bad {
		if _, err := o.normalise(); !errors.Is(err, ErrOptions) {
			t.Fatalf("accepted invalid options: %v", err)
		}
	}
	if err := Run(context.Background(), opts, nil); !errors.Is(err, ErrOptions) {
		t.Fatal(err)
	}
}

func TestManagedSOCKSEndToEndAndBackendDeath(t *testing.T) {
	opts, _ := fixture(t, Xray, helperConfig{Auth: socks5.Credentials{Username: "managed", Password: "private"}})
	front, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer front.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, opts, func(ctx context.Context) error {
			close(ready)
			return (relay.Server{Config: *core.DefaultConfig(), SOCKS5: true, Backend: &socks5.Dialer{Address: opts.Address, Auth: opts.Auth}}).Serve(ctx, front)
		})
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatal(err)
	case <-time.After(5 * time.Second):
		t.Fatal("frontend never started")
	}
	client := socks5.Dialer{Address: front.Addr().String(), Timeout: time.Second}
	c, err := client.DialContext(ctx, "tcp", "echo.invalid:443")
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(time.Second))
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 4)
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "ping" {
		t.Fatal(string(b), err)
	}
	c.Close()
	if c, err := client.DialContext(ctx, "tcp", "stop.invalid:1"); err == nil {
		c.Close()
		t.Fatal("backend should exit")
	}
	select {
	case err := <-done:
		if !errors.Is(err, ErrExited) {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("frontend survived backend death")
	}
	replacement, err := net.Listen("tcp", front.Addr().String())
	if err != nil {
		t.Fatal("frontend listener not closed", err)
	}
	replacement.Close()
}

func TestNativeCheckTimeoutAndCancelledStart(t *testing.T) {
	opts, _ := fixture(t, Xray, helperConfig{Mode: "check-hang"})
	opts.CommandTimeout = time.Second
	if p, err := Start(context.Background(), opts); p != nil || !errors.Is(err, ErrValidation) {
		t.Fatal(p, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if p, err := Start(ctx, opts); p != nil || !errors.Is(err, context.Canceled) {
		t.Fatal(p, err)
	}
}
