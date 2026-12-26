//go:build linux || windows

package lane

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/pangeavpn/tectonic/internal/keepalive"
)

// A lane's socket keeps alive as Chrome's do, whichever way it was opened, and Control still runs.
func TestLaneSocketsKeepAliveAsChromes(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	for name, dial := range map[string]func() (net.Conn, error){
		"left to the lane": func() (net.Conn, error) {
			return dialTCP(context.Background(), DialConfig{Addr: ln.Addr().String()})
		},
		"by Dialer": func() (net.Conn, error) { return Dialer(nil).Dial("tcp", ln.Addr().String()) },
	} {
		c, err := dial()
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		on, idle, interval, err := keepalive.Of(c)
		if err != nil {
			t.Fatal(err)
		}
		if !on || idle != 45*time.Second || interval != 45*time.Second {
			t.Errorf("%s: keep-alive %v, after %v and every %v; Chrome's is after 45s and every 45s", name, on, idle, interval)
		}
	}
}

func TestPhonesSendNoKeepAliveProbes(t *testing.T) {
	for goos, want := range map[string]bool{"android": false, "ios": false, "darwin": true, "linux": true, "windows": true} {
		d, cfg := chromeKeepAlive(goos)
		// net.Dialer goes by KeepAlive unless the config is enabled, and leaves it off below zero.
		if on := cfg.Enable || d >= 0; on != want {
			t.Errorf("%s: keep-alive %v, want %v", goos, on, want)
		}
	}
}
