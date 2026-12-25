package tectonic_test

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/tuntest"

	"github.com/pangeavpn/tectonic"
)

// deadLink is a client's way to the node that can go without a word, as Wi-Fi with no uplink does:
// its connections end, and a SYN gets no answer until the dial is given up.
type deadLink struct {
	mu    sync.Mutex
	down  bool
	conns []net.Conn
	hung  int
}

func (l *deadLink) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	l.mu.Lock()
	down := l.down
	if down {
		l.hung++
	}
	l.mu.Unlock()
	if down {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
	if err == nil {
		l.mu.Lock()
		l.conns = append(l.conns, c)
		l.mu.Unlock()
	}
	return c, err
}

func (l *deadLink) set(down bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.down = down
	if down {
		for _, c := range l.conns {
			c.Close()
		}
		l.conns = nil
	}
}

func (l *deadLink) hanging() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.hung
}

// The network goes and the same one comes back while two dials hang: told of it, the session is on a
// new lane at once, rather than when those dials run out their 20 s.
func TestTheSessionIsBackAtOnceWhenTheNetworkReturns(t *testing.T) {
	var link deadLink
	client, srv, c, _ := tunnel(t, func(cfg *tectonic.Config) {
		cfg.SNIMode = tectonic.SNIOwn
		cfg.DialContext = link.dial
	})
	ping := tuntest.Ping(serverIP, clientIP)
	client.tun.Outbound <- ping
	expectPacket(t, srv.tun.Inbound, ping)

	link.set(true)
	for deadline := time.Now().Add(15 * time.Second); link.hanging() < 2; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d dials hang on the dead link, want 2", link.hanging())
		}
		client.tun.Outbound <- ping // traffic keeps the pool wanting a lane
	}
	link.set(false)
	for len(srv.tun.Inbound) > 0 {
		<-srv.tun.Inbound
	}
	back := time.Now()
	c.NetworkReturned()
	client.tun.Outbound <- ping
	expectPacket(t, srv.tun.Inbound, ping)
	if took := time.Since(back); took > 3*time.Second {
		t.Fatalf("the first packet crossed %v after the network returned", took)
	} else {
		t.Logf("the first packet crossed %v after the network returned", took)
	}
}
