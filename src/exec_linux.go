//go:build linux

package main

import (
	"os/exec"
	"syscall"
)

func configureCommand(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func terminateCommand(cmd *exec.Cmd) {
	if cmd.Process == nil {
		return
	}
	// The shell and every descendant share this process group. Killing the
	// group prevents grandchildren from surviving a timed-out command.
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
}
