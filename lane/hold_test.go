package lane

import (
	"math"
	"net"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/pangeavpn/tectonic/shape"
	"github.com/pangeavpn/tectonic/wire"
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

// fullLane returns a lane that has reached its capacity of rate bytes a
// second, with DATA queued that its pacer is holding back. The round trip is
// long, so the window stays open.
func fullLane(t *testing.T, rate float64) (*Lane, *recordConn) {
	t.Helper()
	l, rc := pipeLane(t, testProfile())
	if err := l.Start(nil); err != nil {
		t.Fatal(err)
	}
	waitWrites(t, rc, 1)
	l.lastData.Store(time.Now().UnixNano())
	l.rate.Store(math.Float64bits(rate))
	l.baseRTT.Store(int64(2 * time.Second))
	l.rateSeen.Store(true)
	l.late.Store(true)
	l.full.Store(true)
	queue(l, 100)
	// Past the pacer's burst: the second record goes 15 ms in, and the
	// third not before 100.
	time.Sleep(40 * time.Millisecond)
	return l, rc
}

func TestSmallPacketGoesPastThePacer(t *testing.T) {
	// At 100 KB/s the pacer leaves about 100 ms between full records. A
	// ping that arrives meanwhile goes at once, and takes none of the DATA
	// the pacer is holding with it.
	l, rc := fullLane(t, 100e3)
	if d := untilWritten(t, l, rc, 100); d > 40*time.Millisecond {
		t.Fatalf("a small packet waited %v behind the pacer", d)
	}
	sizes := rc.sizes()
	if got := sizes[len(sizes)-1]; got > 256 {
		t.Fatalf("the record that carried the small packet is %d bytes: it took DATA with it", got)
	}
	// So does a control frame.
	n := len(sizes)
	start := time.Now()
	l.Lost(wire.Lost{Index: 1, Counter: 1, Count: 1})
	waitWrites(t, rc, n+1)
	if d := time.Since(start); d > 40*time.Millisecond {
		t.Fatalf("a control frame waited %v behind the pacer", d)
	}
}

func TestMoreDataDoesNotWakeAWriterThatMayNotSendIt(t *testing.T) {
	l, rc := pipeLane(t, testProfile())
	lim := &stepLimiter{}
	lim.hold = true
	l.limit = lim
	if err := l.Start(nil); err != nil {
		t.Fatal(err)
	}
	waitWrites(t, rc, 1)
	// The writer asks the limit again every limitNap, and not for each
	// packet that joins the queue meanwhile.
	start := time.Now()
	const pkts = 200
	for i := range pkts {
		l.Send(make([]byte, 1400))
		for time.Since(start) < time.Duration(i)*50*time.Microsecond {
			runtime.Gosched()
		}
	}
	most := int(time.Since(start)/limitNap) + 10
	lim.mu.Lock()
	defer lim.mu.Unlock()
	if lim.asked > most {
		t.Fatalf("the writer woke %d times for %d packets, want at most %d", lim.asked, pkts, most)
	}
}

func TestAcknowledgementsPastWaitingDataShareRecords(t *testing.T) {
	// A transfer both ways: DATA waits its turn, and the acknowledgements
	// of what is arriving go past it. They wait for each other as they do
	// when they are all there is to send, rather than go one to a record.
	lim := &fakeLimiter{hold: true}
	for _, tc := range []struct {
		name  string
		start func(t *testing.T) (*Lane, *recordConn)
	}{
		{"pacer", func(t *testing.T) (*Lane, *recordConn) { return fullLane(t, 100e3) }},
		{"send limit", func(t *testing.T) (*Lane, *recordConn) {
			l, rc := pipeLane(t, testProfile())
			l.limit = lim
			if err := l.Start(nil); err != nil {
				t.Fatal(err)
			}
			waitWrites(t, rc, 1)
			queue(l, 4)
			return l, rc
		}},
		{"window", func(t *testing.T) (*Lane, *recordConn) {
			l, rc := pipeLane(t, testProfile())
			if err := l.Start(nil); err != nil {
				t.Fatal(err)
			}
			waitWrites(t, rc, 1)
			queue(l, 100) // nothing answers the lane's PINGs
			time.Sleep(20 * time.Millisecond)
			if l.windowOpen() {
				t.Fatal("the window is still open")
			}
			return l, rc
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, rc := tc.start(t)
			before := l.Stats()
			start := time.Now()
			const acks = 60
			for i := range acks {
				receive(l)
				l.Send(make([]byte, 96))
				for time.Since(start) < time.Duration(i+1)*500*time.Microsecond {
				}
			}
			took := time.Since(start)
			for l.Stats().PacketsSent < before.PacketsSent+acks {
				if time.Since(start) > 5*time.Second {
					t.Fatalf("%d of %d acknowledgements went", l.Stats().PacketsSent-before.PacketsSent, acks)
				}
				time.Sleep(time.Millisecond)
			}
			// One record every ackHold, one more at each end, and perhaps
			// one of DATA.
			if n, want := len(rc.sizes()), int(took/ackHold)+3; uint64(n) > before.RecordsSent+1+uint64(want) {
				t.Fatalf("%d acknowledgements over %v in %d records, want at most %d", acks, took, uint64(n)-before.RecordsSent-1, want)
			}
		})
	}
}

func TestLonePacketsAreNotHeldForATrain(t *testing.T) {
	l, rc := holdLane(t, Options{})
	waits := func(size int) bool {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.data = append(l.data, make([]byte, size))
		defer func() { l.data = nil }()
		return l.holdFor(time.Now(), false, false) > 0
	}
	alone := func(n int) {
		for range n {
			n := len(rc.sizes())
			time.Sleep(2 * trainGap)
			l.Send(make([]byte, 300))
			waitWrites(t, rc, n+1)
		}
	}
	alone(loneAfter - 1)
	if !waits(300) {
		t.Fatalf("a packet does not wait for more after %d on their own", loneAfter-1)
	}
	alone(1)
	if waits(300) {
		t.Fatalf("a packet still waits for more after %d on their own", loneAfter)
	}
	// It is only that one packet that does not wait: a transfer and its
	// acknowledgements do as they did.
	l.mu.Lock()
	l.data = append(l.data, make([]byte, 1400))
	if got := l.holdFor(time.Now(), true, false); got != coalesceDelay {
		t.Errorf("a bulk record waits %v, want %v", got, coalesceDelay)
	}
	l.data = nil
	receive(l)
	l.small = append(l.small, make([]byte, 96))
	if got := l.holdFor(time.Now(), false, false); got != ackHold {
		t.Errorf("an acknowledgement waits %v, want %v", got, ackHold)
	}
	l.small = nil
	l.rxBusy.Store(false)
	l.mu.Unlock()
	// The first packet of a train goes by itself, and the rest wait for
	// each other again.
	n := drained(t, l, rc)
	time.Sleep(2 * trainGap)
	l.Send(make([]byte, 300))
	waitWrites(t, rc, n+1)
	l.Send(make([]byte, 300))
	l.Send(make([]byte, 300))
	if got := drained(t, l, rc); got != n+2 {
		t.Errorf("a train of three went in %d records, want 2", got-n)
	}
	if !waits(300) {
		t.Error("a packet does not wait for more straight after a train")
	}
}

func TestHoldsAllowForLateTimers(t *testing.T) {
	const us = time.Microsecond
	for _, tc := range []struct{ hold, late, want time.Duration }{
		{flushDelay, 0, flushDelay},
		{100 * us, 0, 100 * us},
		{0, 0, 0},
		{flushDelay, 500 * us, 500 * us},
		{900 * us, 500 * us, 0}, // the timer would be later than the wait is long
		{300 * us, 500 * us, 0},
	} {
		if got := punctual(tc.hold, tc.late); got != tc.want {
			t.Errorf("punctual(%v, %v) = %v, want %v", tc.hold, tc.late, got, tc.want)
		}
	}
	// Only the wait of interactive traffic is short enough for it to matter.
	defer func(d time.Duration) { timersLate = d }(timersLate)
	timersLate = 500 * us
	l, _ := pipeLane(t, testProfile())
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.data = [][]byte{make([]byte, 1400)}
	if got := l.holdFor(now, false, false); got != 500*us {
		t.Errorf("an interactive record asks for %v, want 500µs", got)
	}
	if got := l.holdFor(now, true, false); got != coalesceDelay {
		t.Errorf("a bulk record asks for %v, want %v", got, coalesceDelay)
	}
	l.data, l.small = nil, [][]byte{make([]byte, 96)}
	receive(l)
	if got := l.holdFor(now, false, false); got != ackHold {
		t.Errorf("an acknowledgement asks for %v, want %v", got, ackHold)
	}
}
