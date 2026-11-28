//go:build !unix

package backend

import "os/exec"

// Windows has no portable graceful console signal through os.Process.Signal.
// Job Object/process-tree supervision is not implemented: the configured backend
// must stay in the foreground and must not launch independent worker processes.
func configureProcess(cmd *exec.Cmd)    {}
func terminate(cmd *exec.Cmd) error     { return cmd.Process.Kill() }
func kill(cmd *exec.Cmd) error          { return cmd.Process.Kill() }
func killRemaining(cmd *exec.Cmd) error { return nil }
