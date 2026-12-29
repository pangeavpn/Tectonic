package lane

import (
	"math"
	"sync"
	"testing"
	"time"

	"github.com/pangeavpn/tectonic/shape"
	"github.com/pangeavpn/tectonic/wire"
)

// fakeLimiter holds DATA back while hold is set and notes what it is told.
type fakeLimiter struct {
	mu      sync.Mutex
	hold    bool
	wrote   int
	reports []Progress
}

func (f *fakeLimiter) Wait(time.Time, bool) time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.hold {
		return 50 * time.Millisecond
	}
	return 0
}

func (f *fakeLimiter) Wrote(_ time.Time, n int) {
	f.mu.Lock()
	f.wrote += n
	f.mu.Unlock()
}

func (f *fakeLimiter) Report(_ time.Time, p Progress) {
	f.mu.Lock()
	f.reports = append(f.reports, p)
	f.mu.Unlock()
}

func (f *fakeLimiter) set(hold bool) {
	f.mu.Lock()
	f.hold = hold
	f.mu.Unlock()
}

func (f *fakeLimiter) written() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.wrote
}

func TestSendLimitHoldsDataAndNothingElse(t *testing.T) {
	prof := shape.Default()
	prof.ServerFirstFlight = []shape.IntRange{{Min: 2000, Max: 2000}}
	l, rc := pipeLane(t, prof)
	lim := &fakeLimiter{hold: true}
	l.limit = lim
	if err := l.Start(nil); err != nil {
		t.Fatal(err)
	}
	waitWrites(t, rc, 1)

	// The session is over its limit: full-size packets wait in the lane.
	for range 4 {
		l.Send(make([]byte, 1400))
	}
	time.Sleep(30 * time.Millisecond)
	if got := rc.sizes()[1:]; len(got) != 0 {
		t.Fatalf("records %v written while the limit held DATA back", got)
	}
	// A small packet does not wait: a ping, an ACK inside the tunnel.
	start := time.Now()
	l.Send(make([]byte, 100))
	waitWrites(t, rc, 2)
	if d := time.Since(start); d > 20*time.Millisecond {
		t.Fatalf("a small packet waited %v behind the limit", d)
	}
	if got := rc.sizes()[1]; got > 256 {
		t.Fatalf("the record that carried the small packet is %d bytes: it took DATA with it", got)
	}
	// Nor does a control frame.
	l.Retire()
	waitWrites(t, rc, 3)
	if lim.written() != 0 {
		t.Fatalf("%d bytes counted against the limit for records that carried none of what it holds", lim.written())
	}
	// When the limit lets go, the packets follow, and are counted.
	lim.set(false)
	waitBytes(t, rc, 2000+4*1403)
	deadline := time.Now().Add(time.Second)
	for lim.written() < 4*1403 {
		if time.Now().After(deadline) {
			t.Fatalf("%d bytes counted against the limit, want at least %d", lim.written(), 4*1403)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestLaneReportsWhatItsConnectionDid(t *testing.T) {
	l, _ := pipeLane(t, nil)
	lim := &fakeLimiter{}
	l.limit = lim
	now := time.Now()
	base := tcpInfo{rtt: 50 * time.Millisecond, minRTT: 50 * time.Millisecond, cwnd: 100 * 1448, mss: 1448}
	at := func(sent, resent uint64, segs, delivered uint32, rtt time.Duration) tcpInfo {
		ti := base
		ti.bytesSent, ti.bytesResent, ti.segsSent, ti.delivered, ti.rtt = sent, resent, segs, delivered, rtt
		return ti
	}
	// The first reading only says where the connection stands.
	l.noteTCPInfo(at(100_000, 0, 100, 90, 50*time.Millisecond), now)
	if len(lim.reports) != 0 {
		t.Fatalf("reports %+v from the first reading", lim.reports)
	}
	// 50 KB more sent in 50 segments, 5 KB of it again; 40 segments
	// delivered, taken at the 1000 bytes the connection's segments
	// average. The round trip has risen by half: a queue on the path.
	l.noteTCPInfo(at(150_000, 5_000, 150, 130, 75*time.Millisecond), now)
	want := Progress{Sent: 50_000, Resent: 5_000, Delivered: 40_000, RTT: 75 * time.Millisecond, Queued: true, MinRTT: 50 * time.Millisecond, Lanes: 1}
	if len(lim.reports) != 1 || lim.reports[0] != want {
		t.Fatalf("reports %+v, want %+v", lim.reports, want)
	}
	// Nothing more sent, but acknowledgements still arriving.
	l.noteTCPInfo(at(150_000, 5_000, 150, 150, 52*time.Millisecond), now)
	want = Progress{Delivered: 20_000, RTT: 52 * time.Millisecond, MinRTT: 50 * time.Millisecond}
	if len(lim.reports) != 2 || lim.reports[1] != want {
		t.Fatalf("second report %+v, want %+v", lim.reports[len(lim.reports)-1], want)
	}
	// A reading taken earlier that arrives late adds nothing, and a later
	// one is still counted from the right place.
	l.noteTCPInfo(at(120_000, 0, 120, 100, 50*time.Millisecond), now)
	l.noteTCPInfo(at(160_000, 5_000, 160, 160, 50*time.Millisecond), now)
	want = Progress{Sent: 10_000, Delivered: 10_000, RTT: 50 * time.Millisecond, MinRTT: 50 * time.Millisecond}
	if len(lim.reports) != 3 || lim.reports[2] != want {
		t.Fatalf("reports %+v, want a third of %+v", lim.reports, want)
	}
	// Nothing new at all: nothing to report.
	l.noteTCPInfo(at(160_000, 5_000, 160, 160, 50*time.Millisecond), now)
	if len(lim.reports) != 3 {
		t.Fatalf("%d reports, want 3", len(lim.reports))
	}
}

func TestEstimateCountsAQueueTheLimitIsHolding(t *testing.T) {
	// The connection has all the window it could want, so by the kernel's
	// figures nothing waits. But the session's send limit is holding the
	// lane to 100 KB/s, which is what its queue has been leaving at.
	l, _ := laneWithSock(t, &sockState{cwnd: 900 * 1448, rtt: 50 * time.Millisecond})
	half := l.RTT() / 2
	if eta := l.ETA(50_000); eta != half {
		t.Fatalf("ETA with a free window and nothing known about the queue = %v, want %v", eta, half)
	}
	l.drain.Store(math.Float64bits(100e3))
	if eta := l.ETA(50_000); !near(eta, half+500*time.Millisecond, 5*time.Millisecond) {
		t.Fatalf("ETA for 50 KB in a queue leaving at 100 KB/s = %v, want about %v", eta, half+500*time.Millisecond)
	}
}

// A peer that sends PINGs faster than the lane writes, or that has stopped
// reading, cannot grow the queue of control frames without bound: past
// maxCtrl its PINGs go unanswered.
func TestPingFloodDoesNotGrowTheControlQueue(t *testing.T) {
	l, rc, far := recordLane(t, nil)
	release := rc.holdWrites() // the lane sends no PINGs of its own now
	defer release()

	// A PONG is 11 bytes, so maxCtrl holds about 1500 of them. Every PING
	// goes in one write, which returns once the lane has read them all.
	const pings = 6000
	var b []byte
	for range pings {
		b = wire.AppendHeader(b, wire.TypePing, wire.PingLen)
		b = wire.AppendPing(b, wire.NewPingToken())
	}
	if err := far.write(b); err != nil {
		t.Fatal(err)
	}
	// The lane has taken the bytes; give its reader a moment to work
	// through them, and watch the queue while it does.
	worst := 0
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		l.mu.Lock()
		n := len(l.ctrl)
		l.mu.Unlock()
		worst = max(worst, n)
		time.Sleep(time.Millisecond)
	}
	if worst == 0 {
		t.Fatal("the control queue never grew; the test no longer drives the path it guards")
	}
	t.Logf("the control queue peaked at %d bytes, against a cap of %d and %d bytes of PONGs asked for",
		worst, maxCtrl, pings*(wire.HeaderLen+wire.PingLen))
	// The cap leaves room for the PONG that is checked against it and for
	// this end's own PING, so the queue and a PING still make one record.
	// A byte more and the write would go out as a full record and a few
	// bytes after it, which nothing else on the wire does. Uncapped the
	// queue reached 49544 bytes here.
	if worst > maxCtrl {
		t.Fatalf("the control queue reached %d bytes, past the %d cap", worst, maxCtrl)
	}
	if worst+pongLen > shape.MaxRecord {
		t.Fatalf("a queue of %d bytes and a PING make %d, more than the %d a record holds",
			worst, worst+pongLen, shape.MaxRecord)
	}
}

// What the lanes of a session have on their way is added up from what each reports, so a lane that ends has
// to take its part back, and say nothing more.
func TestLaneTakesBackWhatItHadOutstanding(t *testing.T) {
	l, _ := pipeLane(t, nil)
	lim := &fakeLimiter{}
	l.limit = lim
	sum := func() (n int64) {
		lim.mu.Lock()
		defer lim.mu.Unlock()
		for _, p := range lim.reports {
			n += p.Outstanding
		}
		return n
	}
	now := time.Now()
	ti := tcpInfo{rtt: 50 * time.Millisecond, minRTT: 50 * time.Millisecond, cwnd: 100 * 1448, mss: 1448, bytesSent: 90_000, segsSent: 90}
	ti.inflight, ti.notsent = 60_000, 5_000
	l.noteTCPInfo(ti, now)
	if sum() != 65_000 {
		t.Fatalf("%d bytes outstanding after the first reading, want 65000", sum())
	}
	ti.inflight, ti.notsent, ti.delivered = 20_000, 0, 40
	l.noteTCPInfo(ti, now)
	if sum() != 20_000 {
		t.Fatalf("%d bytes outstanding, want 20000", sum())
	}
	lanes := func() (n int) {
		for _, p := range lim.reports {
			n += p.Lanes
		}
		return n
	}
	if lanes() != 1 {
		t.Fatalf("one lane counts as %d", lanes())
	}
	l.finish(nil)
	ti.inflight, ti.delivered = 10_000, 50
	l.noteTCPInfo(ti, now)
	if sum() != 0 || lanes() != 0 {
		t.Fatalf("a lane that has ended leaves %d bytes and %d lanes in the count", sum(), lanes())
	}
}

// A lane counts against the session's bound for no more than it could have on a path that delivers what it
// delivers: one on a dying path, or whose peer has stopped reading, must not take the room of the others.
func TestLaneThatDeliversLittleCountsForLittle(t *testing.T) {
	for _, c := range []struct {
		name        string
		segs        uint32 // delivered every 100 ms
		least, most int64
	}{{"healthy", 430, 219_000, 219_000}, {"fading", 9, 0, 50_000}, {"dead", 0, 0, 0}} {
		l, _ := pipeLane(t, nil)
		lim := &fakeLimiter{}
		l.limit = lim
		sum := func() (n int64) {
			lim.mu.Lock()
			defer lim.mu.Unlock()
			for _, p := range lim.reports {
				n += p.Outstanding
			}
			return n
		}
		ti := tcpInfo{rtt: 35 * time.Millisecond, minRTT: 15 * time.Millisecond, cwnd: 130 * 1448, mss: 1448,
			bytesSent: 1_448_000, segsSent: 1000, inflight: 187_000, notsent: 32_000}
		now := time.Now()
		run := func(steps int, segs uint32) {
			for range steps {
				l.noteTCPInfo(ti, now)
				now = now.Add(100 * time.Millisecond)
				ti.delivered += segs
			}
		}
		run(10, 430)
		if got := sum(); got != 219_000 {
			t.Fatalf("%s: a lane at work counts for %d bytes, want all of its 219000", c.name, got)
		}
		run(10, c.segs)
		if got := sum(); got < c.least || got > c.most {
			t.Errorf("%s: counts for %d bytes, want %d to %d", c.name, got, c.least, c.most)
		}
		// It comes back.
		run(6, 430)
		if got := sum(); got != 219_000 {
			t.Errorf("%s: counts for %d bytes once it delivers again, want 219000", c.name, got)
		}
	}
}

// A delivery that shows up after a hundred readings without one came in a batch; one that shows up because the
// lane is read for the first time in a while may have come in at any time.
func TestLaneReportsHowLongItWasNotRead(t *testing.T) {
	l, _ := pipeLane(t, nil)
	lim := &fakeLimiter{}
	l.limit = lim
	ti := tcpInfo{rtt: 30 * time.Millisecond, minRTT: 30 * time.Millisecond, cwnd: 130 * 1448, mss: 1448, bytesSent: 1_448_000, segsSent: 1000, inflight: 150_000}
	now := time.Now()
	read := func(after time.Duration, segs uint32) time.Duration {
		now = now.Add(after)
		ti.delivered += segs
		l.noteTCPInfo(ti, now)
		return lim.reports[len(lim.reports)-1].Since
	}
	read(0, 0)
	for range 40 {
		read(time.Millisecond, 0)
	}
	if got := read(time.Millisecond, 50); got != time.Millisecond {
		t.Errorf("%v since the last reading, want 1ms", got)
	}
	if got := read(100*time.Millisecond, 50); got != 100*time.Millisecond {
		t.Errorf("%v since the last reading, want 100ms", got)
	}
}

// A lane that carries a call or a game always has something on its way, and little gets through it. A burst on
// top of that is not acknowledged for a round trip either.
func TestLaneThatBurstsAfterATrickleCountsInFull(t *testing.T) {
	for _, c := range []struct {
		rtt  time.Duration
		segs float64 // on their way, one sent every 15 ms
	}{{30 * time.Millisecond, 2}, {100 * time.Millisecond, 7}} {
		l, _ := pipeLane(t, nil)
		lim := &fakeLimiter{}
		l.limit = lim
		ti := tcpInfo{rtt: c.rtt, minRTT: c.rtt, cwnd: 900 * 1448, mss: 1448, bytesSent: 300, segsSent: 1, inflight: c.segs * 1448}
		now := time.Now()
		for i := range 200 { // of 5 ms
			if i%3 == 0 {
				ti.bytesSent, ti.segsSent, ti.delivered = ti.bytesSent+300, ti.segsSent+1, ti.delivered+1
			}
			l.noteTCPInfo(ti, now)
			now = now.Add(5 * time.Millisecond)
		}
		for _, held := range []float64{60_000, 120_000, 200_000, 250_000, 300_000} {
			ti.inflight = held
			ti.bytesSent, ti.segsSent = ti.bytesSent+60_000, ti.segsSent+42
			l.noteTCPInfo(ti, now)
			now = now.Add(5 * time.Millisecond)
			var n int64
			for _, p := range lim.reports {
				n += p.Outstanding
			}
			if n != int64(held) {
				t.Errorf("round trip %v: counts for %d bytes of the %.0f it holds", c.rtt, n, held)
			}
		}
	}
}

// The kernel counts deliveries in segments. A lane that has carried a game for minutes and then a download must
// not take the download's segments for the game's.
func TestLaneTakesDeliveriesAtTheSizeOfItsLateSegments(t *testing.T) {
	l, _ := pipeLane(t, nil)
	lim := &fakeLimiter{}
	l.limit = lim
	now := time.Now()
	ti := tcpInfo{rtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond, cwnd: 900 * 1448, mss: 1448, bytesSent: 280, segsSent: 1, delivered: 1}
	l.noteTCPInfo(ti, now)
	send := func(segs uint32, size uint64) uint64 {
		now = now.Add(10 * time.Millisecond)
		ti.segsSent, ti.delivered, ti.bytesSent = ti.segsSent+segs, ti.delivered+segs, ti.bytesSent+uint64(segs)*size
		l.noteTCPInfo(ti, now)
		return lim.reports[len(lim.reports)-1].Delivered
	}
	for range 1000 {
		send(11, 280)
	}
	for range 50 { // half a second at 50 Mbit/s
		send(43, 1448)
	}
	if got, want := send(43, 1448), uint64(43*1448); got < want*9/10 || got > want {
		t.Fatalf("%d bytes delivered in 43 full segments, want about %d", got, want)
	}
}

// The first bytes after a pause are not acknowledged for a round trip, which is no sign of a dead path.
func TestLaneThatStartsAgainCountsInFull(t *testing.T) {
	l, _ := pipeLane(t, nil)
	lim := &fakeLimiter{}
	l.limit = lim
	ti := tcpInfo{rtt: 200 * time.Millisecond, minRTT: 200 * time.Millisecond, cwnd: 130 * 1448, mss: 1448, bytesSent: 1_448_000, segsSent: 1000}
	now := time.Now()
	l.noteTCPInfo(ti, now)
	now = now.Add(time.Minute)
	ti.inflight = 100_000
	for range 19 { // of 10 ms
		l.noteTCPInfo(ti, now)
		now = now.Add(10 * time.Millisecond)
	}
	var n int64
	for _, p := range lim.reports {
		n += p.Outstanding
	}
	if n != 100_000 {
		t.Fatalf("counts for %d bytes in the first round trip, want 100000", n)
	}
}
