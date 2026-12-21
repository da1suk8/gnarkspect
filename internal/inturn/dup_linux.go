package main

import "syscall"

// dup2 makes newfd a copy of oldfd that exec leaves open. Linux on arm64
// has no dup2; dup3 with no flags is the same.
func dup2(oldfd, newfd int) error { return syscall.Dup3(oldfd, newfd, 0) }
