package lane

import (
	"net"
	"sync/atomic"
	"time"
)

// meter counts what a client lane's TCP connection carries, below TLS, where a network that limits a
// connection by the bytes on it counts too. The lane's own counters see a record only once all of it
// has arrived, and a full one holds 16 KB.
type meter struct {
	net.Conn
	recv, sent atomic.Uint64
	heard      atomic.Int64  // unix ns of the last bytes received
	sentHeard  atomic.Uint64 // sent at that moment
}

func (m *meter) Read(b []byte) (int, error) {
	n, err := m.Conn.Read(b)
	if n > 0 {
		m.recv.Add(uint64(n))
		m.sentHeard.Store(m.sent.Load())
		m.heard.Store(time.Now().UnixNano())
	}
	return n, err
}

func (m *meter) Write(b []byte) (int, error) {
	n, err := m.Conn.Write(b)
	m.sent.Add(uint64(n))
	return n, err
}

func (m *meter) lastHeard() time.Time { return time.Unix(0, m.heard.Load()) }

// Carried is what the network has seen of a client lane, TLS and all.
type Carried struct {
	Opened time.Time // when the lane's login went out
	Heard  time.Time // when the last bytes from the node came in
	Recv   uint64    // bytes received
	// Sent is the bytes written by the time the last ones came in. What was written after that may
	// never have left the device.
	Sent uint64
	// Confirmed is how many of the bytes the lane wrote the node says it has.
	Confirmed uint64
	// Asked is when the lane sent the PING whose silence made it count as stalled (see Stalled), and
	// zero if it never did. Long after Heard, it says that the lane was quiet for a while and was then
	// found dead, not that it died in use.
	Asked time.Time
}

// Carried returns what a client lane's connection has carried so far, or in all if it has ended.
func (l *Lane) Carried() Carried {
	if l.meter == nil {
		return Carried{}
	}
	c := Carried{
		Opened: l.created, Heard: l.meter.lastHeard(),
		Recv: l.meter.recv.Load(), Sent: l.meter.sentHeard.Load(), Confirmed: l.confirmedA.Load(),
	}
	if at := l.stalledPing.Load(); at != 0 {
		c.Asked = time.Unix(0, at)
	}
	return c
}

// Stalled is closed once a client lane that has sent the node something has heard nothing back, not a
// byte, for so long that its path must have failed, though nothing closed it. It stays closed should
// the lane come back to life: Carried then says when it was last heard. A lane with nothing to send
// expects no answer, so it never stalls.
func (l *Lane) Stalled() <-chan struct{} { return l.stalledC }
