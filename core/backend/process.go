package backend

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"dpi-core/core/socks5"
)

// Process owns one foreground backend and its private config snapshot. Call
// Close (safe concurrently) or cancel the Start context, then Wait for cleanup.
// No automatic restart is attempted. Done includes process reaping and cleanup.
type Process struct {
	cmd         *exec.Cmd
	done        chan struct{}
	stopOnce    sync.Once
	stopTimeout time.Duration
	err         error // published by closing done
	cleanupErr  error
	version     string
}

func (p *Process) Done() <-chan struct{} { return p.done }
func (p *Process) Version() string       { return p.version }
func (p *Process) Wait() error           { <-p.done; return p.err }

// Close requests graceful termination where supported, then forces termination
// after a bounded grace period. Intentional shutdown doesn't report signal exits;
// Wait still reports ErrExited. Windows uses immediate process termination.
func (p *Process) Close() error {
	p.stopOnce.Do(func() {
		select {
		case <-p.done:
			return
		default:
		}
		_ = terminate(p.cmd)
		timer := time.NewTimer(p.stopTimeout)
		defer timer.Stop()
		select {
		case <-p.done:
			return
		case <-timer.C:
			_ = kill(p.cmd)
		}
	})
	<-p.done
	return p.cleanupErr
}

// Start checks version and native config against a private immutable snapshot,
// refuses a preoccupied local endpoint, starts the backend, then probes SOCKS
// method/auth negotiation only. The context governs the entire child lifetime.
func Start(ctx context.Context, opts Options) (process *Process, retErr error) {
	o, err := opts.normalise()
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	startup, cancel := context.WithTimeout(ctx, o.StartupTimeout)
	defer cancel()
	dir, config, err := snapshot(o.ConfigPath)
	if err != nil {
		return nil, err
	}
	owned := true
	defer func() {
		if owned {
			if err := os.RemoveAll(dir); err != nil {
				retErr = errors.Join(retErr, ErrCleanup)
			}
		}
	}()
	version, err := versionCheck(startup, o, config)
	if err != nil {
		return nil, err
	}
	if _, err := shortCommand(startup, o, config, "check"); err != nil {
		if startup.Err() != nil {
			return nil, startup.Err()
		}
		return nil, ErrValidation
	}
	// Reserve-and-release detects preexisting listeners; it cannot eliminate the
	// bind race with another local process. Use a dedicated private endpoint.
	l, err := net.Listen("tcp", o.Address)
	if err != nil {
		return nil, ErrEndpointBusy
	}
	l.Close()
	cmd := command(o, config, "run")
	if err := cmd.Start(); err != nil {
		return nil, errors.New("cannot start managed backend executable")
	}
	p := &Process{cmd: cmd, done: make(chan struct{}), stopTimeout: o.StopTimeout, version: version}
	owned = false // the waiter now owns the snapshot, even on startup failure
	go func() {
		err := cmd.Wait()
		// For trusted foreground backends, remove any surviving process-group
		// descendants on Unix. Never kill an unrelated externally supplied backend.
		_ = killRemaining(cmd)
		p.err = exitError(err)
		if err := os.RemoveAll(dir); err != nil {
			p.cleanupErr = ErrCleanup
			p.err = errors.Join(p.err, ErrCleanup)
		}
		close(p.done)
	}()
	go func() {
		select {
		case <-ctx.Done():
			_ = p.Close()
		case <-p.done:
		}
	}()
	ready := false
	defer func() {
		if !ready {
			retErr = errors.Join(retErr, p.Close())
		}
	}()
	probe := socks5.Dialer{Address: o.Address, Auth: o.Auth, Timeout: 250 * time.Millisecond}
	timer := time.NewTicker(50 * time.Millisecond)
	defer timer.Stop()
	for {
		select {
		case <-p.done:
			return nil, p.Wait()
		case <-startup.Done():
			return nil, fmt.Errorf("%w: %w", ErrStartup, startup.Err())
		default:
		}
		if err := probe.Probe(startup); err == nil {
			select {
			case <-p.done:
				return nil, p.Wait()
			default:
			}
			if startup.Err() != nil {
				return nil, fmt.Errorf("%w: %w", ErrStartup, startup.Err())
			}
			ready = true
			return p, nil
		}
		select {
		case <-p.done:
			return nil, p.Wait()
		case <-startup.Done():
			return nil, fmt.Errorf("%w: %w", ErrStartup, startup.Err())
		case <-timer.C:
		}
	}
}

func exitError(err error) error {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return fmt.Errorf("%w (status %d)", ErrExited, ee.ExitCode())
	}
	return ErrExited // even status 0 is unexpected while service is requested
}

// Output is never forwarded to user logs. Commands have no shell, inherited
// stdin, or PATH lookup. Relative asset paths resolve from the config directory.
func command(o Options, config, action string) *exec.Cmd {
	cmd := exec.Command(o.Executable, o.Kind.args(action, config)...)
	cmd.Dir = filepath.Dir(o.ConfigPath)
	cmd.Env = childEnv()
	configureProcess(cmd)
	return cmd
}

// cappedOutput discards excess output but reports successful writes so a noisy
// version command cannot block on a full pipe or grow memory without bound.
type cappedOutput struct{ data []byte }

func (w *cappedOutput) Write(b []byte) (int, error) {
	n := len(b)
	room := 4096 - len(w.data)
	if len(b) > room {
		b = b[:room]
	}
	w.data = append(w.data, b...)
	return n, nil
}

func shortCommand(ctx context.Context, o Options, config, action string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, o.CommandTimeout)
	defer cancel()
	cmd := command(o, config, action)
	var out cappedOutput
	if action == "version" {
		cmd.Stdout = &out
	}
	cmd.WaitDelay = time.Second
	if err := cmd.Start(); err != nil {
		return "", errors.New("backend command failed")
	}
	stopped := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { _ = kill(cmd); close(stopped) })
	err := cmd.Wait()
	if !stop() {
		<-stopped
	}
	_ = killRemaining(cmd)
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if err != nil {
		return "", errors.New("backend command failed")
	}
	return string(out.data), nil
}

var versionRE = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$`)

func versionCheck(ctx context.Context, o Options, config string) (string, error) {
	text, err := shortCommand(ctx, o, config, "version")
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", ErrVersion
	}
	line, _, _ := strings.Cut(text, "\n")
	fields := strings.Fields(line)
	var v string
	if o.Kind == Xray && len(fields) >= 2 && fields[0] == "Xray" {
		v = fields[1]
	}
	if o.Kind == SingBox && len(fields) >= 3 && fields[0] == "sing-box" && fields[1] == "version" {
		v = fields[2]
	}
	if len(v) > 64 || !versionRE.MatchString(v) {
		return "", ErrVersion
	}
	return v, nil
}

// Run starts a backend, invokes serve only after readiness, and couples their
// lifetimes. serve MUST return when its context is cancelled. Any backend exit
// cancels serve and returns ErrExited, even for exit status zero. Parent
// cancellation returns the context error. The callback is not invoked before readiness.
func Run(ctx context.Context, opts Options, serve func(context.Context) error) (retErr error) {
	if serve == nil {
		return ErrOptions
	}
	lifetime, cancel := context.WithCancel(ctx)
	defer cancel()
	p, err := Start(lifetime, opts)
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, p.Close()) }()
	served := make(chan error, 1)
	go func() { served <- serve(lifetime) }()
	select {
	case err := <-served:
		cancel()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		select {
		case <-p.Done():
			return p.Wait()
		default:
		}
		return err
	case <-p.Done():
		cancel()
		<-served
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return p.Wait()
	case <-ctx.Done():
		cancel()
		<-served
		return ctx.Err()
	}
}
