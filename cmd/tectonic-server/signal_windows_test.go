package main

import (
	"os"
	"sync"
	"syscall"
	"testing"
)

// Windows has no way for a process to signal itself, so serve's signals
// are delivered to the channel it listens on.
var (
	signalsMu sync.Mutex
	signals   chan<- os.Signal
)

func init() {
	notifySignals = func(c chan<- os.Signal) {
		signalsMu.Lock()
		signals = c
		signalsMu.Unlock()
	}
}

// raise hands sig to the serve that started last.
func raise(t *testing.T, sig syscall.Signal) {
	t.Helper()
	signalsMu.Lock()
	c := signals
	signalsMu.Unlock()
	if c == nil {
		t.Fatal("serve is not listening for signals")
	}
	c <- sig
}
