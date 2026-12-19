//go:build !windows

package main

import (
	"os"
	"syscall"
	"testing"
)

// raise sends this process sig, as an operator would.
func raise(t *testing.T, sig syscall.Signal) {
	t.Helper()
	if err := syscall.Kill(os.Getpid(), sig); err != nil {
		t.Fatal(err)
	}
}
