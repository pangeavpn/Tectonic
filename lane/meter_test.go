package lane

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// deafConn swallows everything both ways once deaf is set, as a path does that has died.
type deafConn struct {
	net.Conn
	deaf atomic.Bool
}

func (c *deafConn) Read(b []byte) (int, error) {
	for {
		n, err := c.Conn.Read(b)
		if err != nil || !c.deaf.Load() {
			return n, err
		}
	}
}

func (c *deafConn) Write(b []byte) (int, error) {
	if c.deaf.Load() {
		return len(b), nil
	}
	return c.Conn.Write(b)
}

func TestLaneStallsWhenItsPathDies(t *testing.T) {
	n := newTestNode(t, nil)
	cfg := n.dialConfig(t, SNIOwn)
	raw, err := net.Dial("tcp", n.addr())
	if err != nil {
		t.Fatal(err)
	}
	path := &deafConn{Conn: raw}
	l := dial(t, withConn(cfg, path))
	waitWelcome(t, l)
	server := n.acceptLane(t)
	for range 20 {
		server.Send(make([]byte, 1000))
	}
	deadline := time.Now().Add(5 * time.Second)
	for l.Stats().DataRecv < 20000 {
		if time.Now().After(deadline) {
			t.Fatal("the node's packets never came")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if c := l.Carried(); c.Recv < 20000 || c.Sent < 1500 || time.Since(c.Heard) > time.Second {
		t.Fatalf("20 KB down a lane, and it carried %+v", c)
	}
	if c := l.Carried(); !c.Asked.IsZero() {
		t.Fatalf("a lane whose PINGs are answered has one unanswered from %v", c.Asked)
	}

	path.deaf.Store(true)
	was := l.Carried().Recv
	// Nothing sent, nothing expected.
	select {
	case <-l.Stalled():
		t.Fatal("an idle lane stalled")
	case <-time.After(suspectMin + stalledFor + 500*time.Millisecond):
	}
	l.Send(make([]byte, 1000))
	sent := time.Now()
	select {
	case <-l.Stalled():
		if el := time.Since(sent); el < stalledFor {
			t.Fatalf("stalled after %v of silence", el)
		}
	case <-l.Done():
		t.Fatalf("the lane ended first: %v", l.Err())
	case <-time.After(DefaultPingTimeout):
		t.Fatal("a lane on a dead path never stalled")
	}
	c := l.Carried()
	if c.Recv != was {
		t.Fatalf("the lane received %d bytes from a dead path", c.Recv-was)
	}
	if wait := c.Asked.Sub(c.Heard); wait < suspectMin+stalledFor || c.Asked.After(time.Now()) {
		t.Fatalf("the PING nothing answered went %v after the last bytes came in, though the lane was idle in between", wait)
	}
}

// withConn has a lane use conn for its connection.
func withConn(cfg DialConfig, conn net.Conn) DialConfig {
	cfg.DialContext = func(context.Context, string, string) (net.Conn, error) { return conn, nil }
	return cfg
}
