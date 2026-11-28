//go:build unix

package backend

import (
	"os/exec"
	"syscall"
)

func configureProcess(cmd *exec.Cmd)    { cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} }
func terminate(cmd *exec.Cmd) error     { return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM) }
func kill(cmd *exec.Cmd) error          { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
func killRemaining(cmd *exec.Cmd) error { return kill(cmd) }
