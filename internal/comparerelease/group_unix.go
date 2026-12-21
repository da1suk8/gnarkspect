//go:build unix

package main

import (
	"os/exec"
	"syscall"
)

// ownGroup has cmd start a process group of its own, so that stopGroup ends
// what it started as well.
func ownGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func stopGroup(cmd *exec.Cmd) {
	syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
}
