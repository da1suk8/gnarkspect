//go:build !unix

package main

import "os/exec"

// Outside Unix a stop ends the process the tool started, and not what that
// process started.
func ownGroup(cmd *exec.Cmd) {}

func stopGroup(cmd *exec.Cmd) {
	cmd.Process.Kill()
}
