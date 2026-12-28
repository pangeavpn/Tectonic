package lane

import (
	"net"
	"testing"
	"time"

	"github.com/pangeavpn/tectonic/shape"
	"github.com/pangeavpn/tectonic/wire"
)

const ms = time.Millisecond

// looks feeds r a look every millisecond from from to to, all of them saying b.
func looks(r *rester, b bbrInfo, from, to time.Time) {
	for t := from; t.Before(to); t = t.Add(ms) {
		r.note(b, t, t.Add(ms/10))
	}
}

// known is a rester that saw a reading of min taken at taken, give or take a millisecond.
func known(min time.Duration, taken time.Time) *rester {
	r := &rester{}
	looks(r, bbrInfo{minRTT: min + 5*ms}, taken.Add(-10*ms), taken)
	looks(r, bbrInfo{minRTT: min}, taken, taken.Add(10*ms))
	return r
}

// A rest leaves time for what is in flight to be acknowledged before the reading expires, and the first
// acknowledgement after it comes once the reading has.
func TestRestStraddlesTheReadingsExpiry(t *testing.T) {
	taken := time.Now()
	const rtt, unsent = 30 * ms, 2 * ms
	p, ok := known(15*ms, taken).plan(rtt, unsent)
	if !ok {
		t.Fatal("no rest planned with the reading's age known")
	}
	expires := taken.Add(bbrWindow)
	if last := p.stop.Add(rtt + unsent); last.After(expires.Add(-restMargin)) {
		t.Fatalf("the last acknowledgement comes %v before the reading expires", expires.Sub(last))
	}
	if first := p.start.Add(15 * ms); first.Before(expires.Add(10 * ms)) {
		t.Fatalf("the first acknowledgement comes %v after the reading expires, within a kernel tick", first.Sub(expires))
	}
	if gap := p.start.Sub(p.stop); gap > 50*ms {
		t.Fatalf("the lane would rest for %v", gap)
	}
	if p.limit.Before(p.start) || p.limit.After(expires.Add(20*ms)) {
		t.Fatalf("a connection that does not drain is waited for until %v after the reading expires", p.limit.Sub(expires))
	}
}

// On a path so long that the connection is still draining when the reading expires, the rest lasts until it
// has drained.
func TestARestOnALongPathLastsUntilItHasDrained(t *testing.T) {
	p, ok := known(150*ms, time.Now()).plan(200*ms, 0)
	if gap := p.start.Sub(p.stop); !ok || gap < 200*ms || gap > 240*ms {
		t.Fatalf("a rest of %v (%v) with 200 ms in flight", gap, ok)
	}
}

// After a cut the lane has hardly been looking, and knows the reading's age only roughly. The rest covers
// the whole of the doubt, which on a long path takes no longer.
func TestARestCoversTheDoubtInTheReadingsAge(t *testing.T) {
	const doubt = 90 * ms
	t0 := time.Now()
	r := &rester{}
	r.note(bbrInfo{minRTT: 160 * ms}, t0, t0)
	r.note(bbrInfo{minRTT: 150 * ms}, t0.Add(doubt), t0.Add(doubt))
	p, ok := r.plan(170*ms, 0)
	if !ok {
		t.Fatalf("no rest with the reading's age %v in doubt", doubt)
	}
	if last := p.stop.Add(170 * ms); last.After(t0.Add(bbrWindow)) {
		t.Fatal("the last acknowledgement may come after the reading has expired")
	}
	if first := p.start.Add(150 * ms); first.Before(t0.Add(doubt + bbrWindow)) {
		t.Fatal("the first acknowledgement may come before the reading has expired")
	}
	if gap := p.start.Sub(p.stop); gap > 200*ms {
		t.Fatalf("a rest of %v on a path of 150 ms", gap)
	}
}

// Without knowing when the reading was taken there is nothing to time a rest by.
func TestNoRestWhileTheReadingsAgeIsInDoubt(t *testing.T) {
	var r rester
	t0 := time.Now()
	if _, ok := r.plan(20*ms, 0); ok {
		t.Fatal("a rest planned before the first look")
	}
	r.note(bbrInfo{minRTT: 15 * ms}, t0, t0)
	if _, ok := r.plan(20*ms, 0); ok {
		t.Fatal("a rest planned after one look")
	}
	// The lane is idle, and nobody looks for a while.
	r.note(bbrInfo{minRTT: 14 * ms}, t0.Add(200*ms), t0.Add(200*ms))
	if _, ok := r.plan(20*ms, 0); ok {
		t.Fatal("a rest planned with the reading's age 200 ms in doubt")
	}
}

// A round trip that has shot up asks for a rest longer than the cut it would spare the lane.
func TestNoRestLongerThanTheCut(t *testing.T) {
	r := known(30*ms, time.Now())
	if p, ok := r.plan(800*ms, 0); ok {
		t.Fatalf("a rest of %v on a path of 30 ms", p.start.Sub(p.stop))
	}
	if p, ok := r.plan(40*ms, time.Second); ok {
		t.Fatalf("a rest of %v for a connection whose rate has collapsed", p.start.Sub(p.stop))
	}
	if _, ok := r.plan(60*ms, 0); !ok {
		t.Fatal("no rest with as much queue as BBR keeps by itself")
	}
}

// A cut sets the clock as well: BBR stamps the reading again when it ends.
func TestTheClockStartsAgainWhenACutEnds(t *testing.T) {
	var r rester
	t0 := time.Now()
	b := bbrInfo{minRTT: 15 * ms}
	looks(&r, b, t0, t0.Add(20*ms))
	b.probing = true
	looks(&r, b, t0.Add(20*ms), t0.Add(220*ms))
	if _, ok := r.plan(20*ms, 0); ok {
		t.Fatal("a rest planned during a cut")
	}
	b.probing = false
	looks(&r, b, t0.Add(220*ms), t0.Add(300*ms))
	p, ok := r.plan(20*ms, 0)
	if want := t0.Add(220*ms + bbrWindow); !ok || p.stop.After(want) || want.Sub(p.stop) > 40*ms {
		t.Fatalf("rest at %v (%v), want shortly before %v", p.stop.Sub(t0), ok, want.Sub(t0))
	}
	if _, cuts := r.counts(); cuts != 1 {
		t.Fatalf("%d cuts counted, want 1", cuts)
	}
}

// Looks are taken on several goroutines. One that arrives after a newer one changes nothing.
func TestALookOutOfTurnIsIgnored(t *testing.T) {
	t0 := time.Now()
	r := known(15*ms, t0)
	before, _ := r.plan(20*ms, 0)
	r.note(bbrInfo{minRTT: 20 * ms}, t0.Add(5*ms), t0.Add(6*ms))
	r.note(bbrInfo{minRTT: 15 * ms}, t0.Add(20*ms), t0.Add(20*ms))
	if after, ok := r.plan(20*ms, 0); !ok || after != before {
		t.Fatalf("an old look moved the rest by %v (%v)", after.stop.Sub(before.stop), ok)
	}
}

// Where rests don't spare the lane the cut the lane gives them up for a while. It makes no difference
// whether the cut came during the rest, because the connection did not drain in time, or after it, because
// the system's BBR works some other way. A rest that works makes up for those before it.
func TestRestsThatDoNotHelpAreGivenUp(t *testing.T) {
	for _, during := range []bool{false, true} {
		now := time.Now()
		r := known(15*ms, now)
		now = now.Add(10 * ms)
		b := bbrInfo{minRTT: 15 * ms}
		step := func(d time.Duration) { looks(r, b, now, now.Add(d)); now = now.Add(d) }
		spoiled := func() {
			r.begin()
			if !during {
				r.end()
			}
			b.probing = true
			step(20 * ms)
			if during {
				r.end()
			}
			b.minRTT ^= 1 // the cut takes its reading
			step(180 * ms)
			b.probing = false
			step(20 * ms)
		}
		allowed := func() bool { _, ok := r.plan(20*ms, 0); return ok }
		for range restMisses - 1 {
			spoiled()
		}
		if !allowed() {
			t.Fatal("gave up too soon")
		}
		r.begin()
		r.end()
		b.minRTT = 16 * ms // BBR took its reading
		step(20 * ms)
		for range restMisses - 1 {
			spoiled()
		}
		if !allowed() {
			t.Fatal("a rest that worked did not count")
		}
		spoiled()
		if allowed() {
			t.Fatalf("still resting after %d that did not help (during the rest: %v)", restMisses, during)
		}
		now = now.Add(restSkip)
		b.minRTT = 17 * ms
		step(20 * ms)
		b.minRTT = 16 * ms
		step(20 * ms)
		if !allowed() {
			t.Fatal("rests were given up for good")
		}
	}
}

func quietLane(t *testing.T) *Lane {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	return New(a, nil, Options{Role: Server})
}

// restingLane is a lane with inflight bytes under way that is due a rest in in.
func restingLane(t *testing.T, inflight float64, in time.Duration) (*Lane, time.Time) {
	t.Helper()
	l := quietLane(t)
	l.srtt.Store(int64(20 * ms))
	l.sock.Store(&sockState{cwnd: 1 << 20, inflight: inflight, rtt: 20 * ms})
	now := time.Now()
	taken := now.Add(in + 20*ms + 20*ms/8 + restMargin - bbrWindow)
	l.rester = known(15*ms, taken)
	l.rester.from, l.rester.to = taken, taken
	l.restAt.Store(int64(now.Add(in).Sub(l.created)))
	return l, now
}

// emptied makes l's connection one with nothing under way.
func emptied(l *Lane) { l.sock.Store(&sockState{cwnd: 1 << 20, rtt: 20 * ms}) }

func TestABusyLaneRestsAndSaysSo(t *testing.T) {
	l, now := restingLane(t, 1<<19, 0)
	now = now.Add(ms)
	wait := l.rest(now)
	if wait <= 0 || wait > 40*ms {
		t.Fatalf("the writer is to wait %v", wait)
	}
	if d := l.restDelay(now, 0); d != wait {
		t.Fatalf("the scheduler is told %v, the writer %v", d, wait)
	}
	emptied(l)
	l.queued = 1 << 16
	now = now.Add(wait)
	if w := l.rest(now); w != 0 {
		t.Fatalf("still resting %v after the end", w)
	}
	if d := l.restDelay(now, 0); d != 0 {
		t.Fatalf("the scheduler is told %v after the end", d)
	}
	if rests, _ := l.rester.counts(); rests != 1 {
		t.Fatalf("%d rests counted, want 1", rests)
	}
	if w := l.rest(now.Add(ms)); w != 0 {
		t.Fatalf("the lane rests again at once, for %v", w)
	}
}

// The scheduler turns to other lanes before a rest, so the lane's writer has often gone to sleep by the time
// it is due, and the connection has drained. The lane rests all the same, and no packet comes back to it
// before the end.
func TestALaneWithAnEmptyQueueRests(t *testing.T) {
	l, now := restingLane(t, 1<<19, restLead)
	if d := l.restDelay(now, 0); d <= 0 {
		t.Fatal("the scheduler is not told of a rest about to begin")
	}
	emptied(l)
	l.restAt.Store(0)
	r := l.resting.Load()
	if r == nil {
		t.Fatal("no rest without the writer")
	}
	for at := now; at.Before(r.start); at = at.Add(ms) {
		if d := l.restDelay(at, 0); d <= 0 {
			t.Fatalf("a packet is sent the lane's way %v before the rest is over", r.start.Sub(at))
		}
	}
	l.queued = 1 << 16
	if w := l.rest(r.stop.Add(5 * ms)); w != r.start.Sub(r.stop.Add(5*ms)) {
		t.Fatalf("a packet that comes during the rest waits %v", w)
	}
	if d := l.restDelay(r.start, 0); d != 0 {
		t.Fatalf("the scheduler is told %v after the rest", d)
	}
}

// A packet that would still be queued when the rest begins stays for all of it.
func TestAQueuedPacketIsPricedWithTheRestAhead(t *testing.T) {
	l, now := restingLane(t, 1<<19, 20*ms)
	if d := l.restDelay(now, 5*ms); d != 0 {
		t.Fatalf("a packet that leaves before the rest is said to wait %v for it", d)
	}
	if d := l.restDelay(now, 25*ms); d < 20*ms {
		t.Fatalf("a packet that is queued when the rest begins is said to wait %v for it", d)
	}
	if l.resting.Load() != nil {
		t.Fatal("the rest was settled long before it is due")
	}
}

// A lane starting again waits a moment for more than a lone small packet, and no longer than that.
func TestARestEndsWithMoreThanASmallPacket(t *testing.T) {
	l, now := restingLane(t, 1<<19, 0)
	now = now.Add(l.rest(now))
	emptied(l)
	l.queued = 100
	if w := l.rest(now); w <= 0 {
		t.Fatal("started again with 100 bytes to send")
	}
	if w := l.rest(now.Add(restStartWait)); w != 0 {
		t.Fatalf("waits %v more", w)
	}
	if !l.fresh {
		t.Fatal("the next record is not known to be the first after a rest")
	}
}

// The first record after a rest is more than one segment whatever there is to put in it, and it alone.
func TestTheFirstRecordAfterARestIsNotLone(t *testing.T) {
	for _, n := range []int{0, 100, 1380, restStart - wire.HeaderLen - 2, restStart - wire.HeaderLen - 1} {
		a, b := net.Pipe()
		l := New(a, nil, Options{Role: Server})
		l.fresh = true
		go l.run()
		buf := make([]byte, shape.MaxRecord)
		for i := range 2 {
			l.Send(make([]byte, n))
			b.SetReadDeadline(time.Now().Add(5 * time.Second))
			got, err := b.Read(buf)
			if err != nil {
				t.Fatal(err)
			}
			if i == 0 && got < restStart-2 {
				t.Errorf("a packet of %d bytes left alone in a record of %d", n, got)
			}
			if i == 1 && n < 1000 && got >= restStart-2 {
				t.Errorf("the second record is padded to %d as well", got)
			}
		}
		a.Close()
		b.Close()
	}
}

// While something is still under way a rest goes on, but not past the moment the cut comes anyway. The
// scheduler is told as much.
func TestARestWaitsForTheConnectionToDrain(t *testing.T) {
	l, now := restingLane(t, 1<<19, 0)
	l.rest(now)
	r := l.resting.Load()
	r.limit = r.start.Add(10 * ms)
	l.queued = 1 << 16
	if w := l.rest(r.start); w <= 0 {
		t.Fatal("started again with 512 KB in flight")
	}
	if d := l.restDelay(r.start, 0); d != 10*ms {
		t.Fatalf("the scheduler is told %v", d)
	}
	if w := l.rest(r.limit); w != 0 {
		t.Fatalf("waits %v more on a connection that does not drain", w)
	}
}

// Once BBR has cut the connection there is nothing left to rest for.
func TestACutEndsTheRest(t *testing.T) {
	l, now := restingLane(t, 1<<19, 0)
	if w := l.rest(now); w <= 0 {
		t.Fatal("no rest")
	}
	l.rester.note(bbrInfo{minRTT: 15 * ms, probing: true}, now.Add(ms), now.Add(ms))
	if w := l.rest(now.Add(2 * ms)); w != 0 {
		t.Fatalf("rests %v more", w)
	}
}

// The time a lane keeps still says nothing about its queue, which holds what the rest keeps back and does
// not refuse it as too old.
func TestARestDoesNotAgeTheQueue(t *testing.T) {
	l, now := restingLane(t, 1<<19, 0)
	r := &rest{stop: now.Add(-70 * ms), start: now.Add(20 * ms), limit: now.Add(20 * ms)}
	l.resting.Store(r)
	l.data = [][]byte{copyPacket(make([]byte, 1400))}
	l.dataAt = []int64{now.Add(-90 * ms).UnixNano()}
	l.queued = minQueueBytes
	if !l.Send(make([]byte, 1400)) {
		t.Fatal("a packet was refused during a rest because the queue stood still for it")
	}
	end := r.start.Add(ms)
	emptied(l)
	if w := l.rest(end); w != 0 {
		t.Fatalf("rests %v more", w)
	}
	if age := time.Duration(end.UnixNano() - l.dataAt[0]); age < 19*ms || age > 21*ms {
		t.Fatalf("a packet that waited 20 ms besides the rest is %v old", age)
	}
	if age := time.Duration(end.UnixNano() - l.dataAt[1]); age < 0 || age > ms {
		t.Fatalf("a packet that came during the rest is %v old", age)
	}
}

// Light traffic hardly notices the cut, and is not held up for it.
func TestAQuietLaneDoesNotRest(t *testing.T) {
	l, now := restingLane(t, 10_000, 0)
	if w := l.rest(now.Add(ms)); w != 0 {
		t.Fatalf("a lane with 10 KB in flight is to rest %v", w)
	}
	if d := l.restDelay(now.Add(ms), 0); d != 0 {
		t.Fatalf("the scheduler is told %v", d)
	}
}

// Too late, the last acknowledgement comes after the reading has expired, and the lane would pay for both.
func TestARestMissedIsNotTakenLate(t *testing.T) {
	l, now := restingLane(t, 1<<19, 0)
	if w := l.rest(now.Add(10 * ms)); w != 0 {
		t.Fatalf("10 ms late, the lane still rests %v", w)
	}
	if d := l.restDelay(now.Add(10*ms), 0); d != 0 {
		t.Fatalf("the scheduler is told %v", d)
	}
}

func TestALaneWithoutBBRNeverRests(t *testing.T) {
	l := quietLane(t)
	l.sock.Store(&sockState{cwnd: 1 << 20, inflight: 1 << 19, rtt: 20 * ms})
	if w, d := l.rest(time.Now()), l.restDelay(time.Now(), 0); w != 0 || d != 0 {
		t.Fatalf("rest %v, delay %v", w, d)
	}
}
