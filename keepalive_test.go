//go:build linux || windows

package tectonic

import (
	"context"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/pangeavpn/tectonic/internal/keepalive"
)

// A mode search opens its connections itself, and as a lane does: with Chrome's keep-alive, and with
// the Control that keeps them out of the tunnel.
func TestModeSearchConnectsAsALaneDoes(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	protected := 0
	r := newModeRig(t, func(cfg *Config) {
		cfg.DialContext = nil
		cfg.Control = func(string, string, syscall.RawConn) error { protected++; return nil }
	})
	c, err := r.d.connect(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if protected != 1 {
		t.Fatalf("Control ran %d times, want once", protected)
	}
	on, idle, interval, err := keepalive.Of(c)
	if err != nil {
		t.Fatal(err)
	}
	if !on || idle != 45*time.Second || interval != 45*time.Second {
		t.Fatalf("keep-alive %v, after %v and every %v; Chrome's is after 45s and every 45s", on, idle, interval)
	}
}
