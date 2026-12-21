//go:build darwin || dragonfly || freebsd || netbsd || openbsd

package main

import "syscall"

// dup2 makes newfd a copy of oldfd that exec leaves open.
func dup2(oldfd, newfd int) error { return syscall.Dup2(oldfd, newfd) }
