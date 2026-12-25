package lane

import (
	"net"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/pangeavpn/tectonic/shape"
)

// holdLane returns a started lane that writes through a recordConn, for
// tests of how long its writer waits. The far end answers its PINGs.
func holdLane(t *testing.T, opts Options) (*Lane, *recordConn) {
	t.Helper()
	a, b := net.Pipe()
	rc := &recordConn{Conn: a}
	opts.Role, opts.Planner = Server, shape.NewPlanner(testProfile())
	l := New(rc, nil, opts)
	// PONGs leave the round trip as it is, 100 ms, rather than make it that
	// of a pipe, on which nothing waits.
	l.hasTCPInfo.Store(true)
	far := &farEnd{t: t, conn: b, done: make(chan struct{})}
	go far.read()
	t.Cleanup(func() { l.Close(); b.Close(); <-far.done })
	if err := l.Start(nil); err != nil {
		t.Fatal(err)
	}
	waitWrites(t, rc, 1)
	return l, rc
}

// receive has the lane take itself to be receiving a transfer.
func receive(l *Lane) {
	l.rxBusy.Store(true)
	l.rxSeen.Store(time.Now().UnixNano())
}

// holdBegun gives the lane's writer time to find what was just queued and
// start waiting for more.
func holdBegun() {
	for start := time.Now(); time.Since(start) < 200*time.Microsecond; {
		runtime.Gosched() // the writer may be next on this very processor
	}
}

// typical is the lower quartile of what several runs of f measure. One run
// alone says as much about the machine's timers as about the lane, and a
// busy machine only ever makes a wait longer.
func typical(f func() time.Duration) time.Duration {
	var ds []time.Duration
	for range 15 {
		ds = append(ds, f())
	}
	slices.Sort(ds)
	return ds[len(ds)/4]
}

// untilWritten sends a packet of size bytes and returns how long the lane
// took to write its next record.
func untilWritten(t *testing.T, l *Lane, rc *recordConn, size int) time.Duration {
	t.Helper()
	n := len(rc.sizes())
	start := time.Now()
	l.Send(make([]byte, size))
	waitWrites(t, rc, n+1)
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return rc.times[n].Sub(start)
}

func TestAHurriedPacketShortensARecordsWait(t *testing.T) {
	// A download's acknowledgement waits ten milliseconds for more like it.
	// A request sent meanwhile shares its record, but not its wait.
	t.Run("request among acknowledgements", func(t *testing.T) {
		l, rc := holdLane(t, Options{})
		var records []int
		d := typical(func() time.Duration {
			n := drained(t, l, rc)
			receive(l)
			l.Send(make([]byte, 96))
			holdBegun()
			d := untilWritten(t, l, rc, 500)
			records = append(records, drained(t, l, rc)-n)
			return d
		})
		if d > ackHold/2 {
			t.Errorf("a request waited %v behind an acknowledgement", d)
		}
		slices.Sort(records)
		if records[len(records)/2] != 1 {
			t.Errorf("records for each request and the acknowledgement before it: %v, want one", records)
		}
	})
	// Acknowledgements alone still wait together.
	t.Run("acknowledgements", func(t *testing.T) {
		l, rc := holdLane(t, Options{})
		if d := typical(func() time.Duration {
			drained(t, l, rc)
			receive(l)
			n := len(rc.sizes())
			start := time.Now()
			for range 4 {
				l.Send(make([]byte, 96))
			}
			waitWrites(t, rc, n+1)
			return time.Since(start)
		}); d < ackHold-time.Millisecond { // less a tick or two of Windows' clock
			t.Errorf("acknowledgements waited %v, want %v", d, ackHold)
		}
	})
	// In gaming mode a game's packet leaves at once, and so does a record
	// that was waiting for more when one joins it.
	t.Run("game packet beside bulk", func(t *testing.T) {
		l, rc := holdLane(t, Options{Urgent: 1280})
		if d := typical(func() time.Duration {
			keepBusy(t, l, rc) // a bulk record waits two milliseconds
			l.Send(make([]byte, 1400))
			holdBegun()
			return untilWritten(t, l, rc, 400)
		}); d > coalesceDelay/2 {
			t.Errorf("a game's packet waited %v for a bulk record to fill", d)
		}
	})
}
