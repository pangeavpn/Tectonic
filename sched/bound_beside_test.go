package sched

import (
	"math/rand/v2"
	"testing"
	"time"

	"github.com/pangeavpn/tectonic/lane"
)

// sharedLine is a line whose queue the session shares with somebody else, in small steps. Each gets the part of
// the line that it has of what is on its way.
type sharedLine struct {
	rate, room float64 // bytes a second, and bytes in the queue at most
	rtt, least time.Duration
	most       float64 // the session has this on its way unless the bound holds it back

	// What the other download has on its way: it grows by grows bytes a second and drops to 0.7 of itself when
	// the queue overflows, as CUBIC does, unless it is steady.
	other, grows float64
	steady       bool
	// Traffic that takes its part of the line whatever the session does.
	burst func(now time.Time) float64

	g   Limiter
	now time.Time
	out float64
}

func newSharedLine(rate float64, rtt, queue time.Duration) *sharedLine {
	return &sharedLine{rate: rate, room: rate * queue.Seconds(), rtt: rtt, least: rtt, most: 2.5 * rate * rtt.Seconds(),
		now: time.Unix(1_800_000_000, 0), g: Limiter{Bound: true}}
}

// run lets d go by and returns the rate the session got.
func (l *sharedLine) run(d time.Duration) float64 {
	const step = time.Millisecond
	var got float64
	for end := l.now.Add(d); l.now.Before(end); l.now = l.now.Add(step) {
		line := l.rate
		if l.burst != nil {
			line -= l.burst(l.now)
		}
		all := l.out + l.other
		// A burst has its own packets in the queue as well, which is never longer than its end.
		trip := min(max(all/line, l.rtt.Seconds()), l.rtt.Seconds()+l.room/l.rate)
		n := min(l.out/max(all/line, trip)*step.Seconds(), l.out)
		was := l.out
		l.out -= n
		got += n
		if !l.steady && l.other > 0 {
			if l.other += l.grows * step.Seconds(); all > l.rate*l.rtt.Seconds()+l.room {
				l.other *= 0.7
			}
		}
		var sent float64
		// What the queue has no room for is lost and sent again later, which here is as good as not sent.
		for sent < 2*l.rate*step.Seconds() && l.out < l.most && l.out+l.other < l.rate*l.rtt.Seconds()+l.room && l.g.Wait(l.now, false) == 0 {
			sent += 1448
			l.out += 1448
			l.g.bound.out.Add(1448)
		}
		l.g.bound.out.Add(-int64(sent))
		l.g.Report(l.now, lane.Progress{Sent: uint64(sent), Delivered: uint64(n), RTT: time.Duration(trip * float64(time.Second)),
			MinRTT: l.least, Outstanding: int64(l.out) - int64(was)})
	}
	return got / d.Seconds()
}

// Beside somebody else's download the session gets what it would get without the bound, whoever came first. Where
// the queue is too short to tell, finding that out costs a little, now and then.
func TestBoundGivesNothingToAnotherDownload(t *testing.T) {
	const rate, rtt = 12.5e6, 15 * time.Millisecond
	for _, queue := range []time.Duration{25 * time.Millisecond, 30 * time.Millisecond, 40 * time.Millisecond, 60 * time.Millisecond, 120 * time.Millisecond} {
		for _, first := range []bool{true, false} {
			for _, steady := range []bool{true, false} {
				share := func(bound bool) float64 {
					l := newSharedLine(rate, rtt, queue)
					l.g.Bound, l.steady, l.grows = bound, steady, 0.2*rate
					l.most = rate * max(2*rtt, rtt+queue/2).Seconds()
					if !first {
						l.run(10 * time.Second)
					}
					l.other = 0.5 * rate * (rtt + queue).Seconds()
					return l.run(60*time.Second) / rate
				}
				least := 0.97
				if queue < 40*time.Millisecond {
					least = 0.95
				}
				if with, without := share(true), share(false); with < least*without {
					t.Errorf("queue %v, other first %v, steady %v: %.3f of the line, and %.3f without the bound", queue, first, steady, with, without)
				}
			}
		}
	}
}

// The bound makes way within a second or two of the other download, before it has given much away, and comes back
// half a minute after it.
func TestBoundMakesWayInTime(t *testing.T) {
	for _, c := range []struct{ rtt, queue time.Duration }{
		{15 * time.Millisecond, 60 * time.Millisecond},
		{15 * time.Millisecond, 120 * time.Millisecond},
		{45 * time.Millisecond, 120 * time.Millisecond},
	} {
		l := newSharedLine(12.5e6, c.rtt, c.queue)
		l.most = 1.8 * l.rate * c.rtt.Seconds()
		l.run(10 * time.Second)
		if l.g.Stats().Bound == 0 {
			t.Fatalf("%+v: no bound with nobody else there", c)
		}
		l.grows, l.other = 2.5e6, 0.5*l.rate*(c.rtt+c.queue).Seconds()
		l.run(1500 * time.Millisecond)
		if s := l.g.Stats(); s.Bound != 0 || s.GaveWay != 1 {
			t.Errorf("%+v: 1.5 s after another download began: %+v", c, s)
		}
		// It goes on giving way for as long as the download lasts, and that counts once.
		for range 90 {
			if l.run(time.Second); l.g.Stats().Bound != 0 {
				t.Fatalf("%+v: bound again beside the other download: %+v", c, l.g.Stats())
			}
		}
		if s := l.g.Stats(); s.GaveWay != 1 {
			t.Errorf("%+v: %+v, want it to have made way once", c, s)
		}
		l.other = 0
		l.run(33 * time.Second)
		if s := l.g.Stats(); s.Bound == 0 {
			t.Errorf("%+v: no bound 33 s after the other download: %+v", c, s)
		}
	}
}

// What a download beside the session spoils: the openings it has widened the margin with, and the round trip of
// lanes that joined later and never saw the path without its queue.
func TestBoundKnowsADeepQueueByTheLeastRoundTrip(t *testing.T) {
	g := Limiter{Bound: true}
	now := time.Unix(1_800_000_000, 0)
	run := func(d, rtt, least time.Duration) {
		for end := now.Add(d); now.Before(end); now = now.Add(5 * time.Millisecond) {
			g.Report(now, lane.Progress{Sent: 60_000, Delivered: 60_000, RTT: rtt, MinRTT: least})
		}
	}
	g.bound.out.Store(1 << 20)
	run((trialWatch+2)*time.Second, 35*time.Millisecond, 15*time.Millisecond)
	if g.Stats().Bound == 0 {
		t.Fatal("no bound on a short queue")
	}
	g.bound.margin = 60 * time.Millisecond
	// The lane that knew the path has gone; this one joined beside the download.
	run(2*time.Second, 65*time.Millisecond, 50*time.Millisecond)
	if s := g.Stats(); s.GaveWay != 1 || s.Bound != 0 {
		t.Fatalf("%+v beside a queue of 50 ms", s)
	}
	if g.bound.margin != boundMargin {
		t.Errorf("margin %v, want what the openings showed forgotten", g.bound.margin)
	}
	// The kernel would have forgotten it by then as well.
	run(nearestFor+deepFor+2*time.Second, 65*time.Millisecond, 50*time.Millisecond)
	if g.Stats().Bound == 0 {
		t.Fatal("still no bound on a route that has been longer for minutes")
	}
}

// An evening's cable line fills its queue of 30 ms for seconds at a time. That is still a short one.
func TestBoundStaysOnAFullShortQueue(t *testing.T) {
	g := Limiter{Bound: true}
	now := time.Unix(1_800_000_000, 0)
	g.bound.out.Store(1 << 20)
	for i := range 24_000 { // of 5 ms
		rtt := 45 * time.Millisecond
		if i%600 >= 400 { // for one second in three
			rtt = 30 * time.Millisecond
		}
		now = now.Add(5 * time.Millisecond)
		g.Report(now, lane.Progress{Sent: 60_000, Delivered: 60_000, RTT: rtt, MinRTT: 15 * time.Millisecond})
	}
	if s := g.Stats(); s.GaveWay != 0 || s.Bound == 0 {
		t.Fatalf("%+v", s)
	}
}

// Neighbours' bursts take their part of the line whatever the session does. The bound stays for them, but for a
// trial now and then, and a rest where that shows more by chance.
func TestBoundStaysOnBesideBursts(t *testing.T) {
	const seeds, secs = 6, 120
	on := 0
	for seed := range uint64(seeds) {
		l := newSharedLine(25e6, 15*time.Millisecond, 30*time.Millisecond)
		rnd := rand.New(rand.NewPCG(seed, 1))
		var until time.Time
		var burst float64
		l.burst = func(now time.Time) float64 {
			if now.After(until) {
				burst = min(rnd.ExpFloat64()*6.9e6, 10.6e6)
				until = now.Add(time.Duration(rnd.ExpFloat64() * float64(100*time.Millisecond)))
			}
			return burst
		}
		for range secs {
			if l.run(time.Second); l.g.Stats().Bound > 0 {
				on++
			}
		}
		if s := l.g.Stats(); s.GaveWay != 0 {
			t.Errorf("seed %d: %+v", seed, s)
		}
	}
	if on < seeds*secs/4 {
		t.Errorf("bound for %d of %d s", on, seeds*secs)
	}
}

// A deep queue the session fills by itself, once nothing limits it, is no reason to go on.
func TestDeepQueueIsNotRenewedByTheSessionItself(t *testing.T) {
	const near = 50 * time.Millisecond
	var q deepQueue
	now := time.Unix(1_800_000_000, 0)
	q.lane(now, near)
	run := func(d, rtt time.Duration) {
		for end := now.Add(d); now.Before(end); {
			now = now.Add(100 * time.Millisecond)
			q.stretch(now, rtt, limitQueue)
		}
	}
	if run(time.Second, 170*time.Millisecond); !q.deep(now) {
		t.Fatal("a queue of 120 ms isn't deep")
	}
	if run(deepFor+time.Second, 170*time.Millisecond); !q.deep(now) {
		t.Fatal("it is no longer, after half a minute")
	}
	if run(deepFor, 2*near); q.deep(now) { // as BBR has it
		t.Fatal("still deep with nobody else there")
	}
}

// What is short depends on what the limit leaves room for: a client's windows leave no more on a long path.
func TestDeepQueueOnALongPath(t *testing.T) {
	for room, want := range map[time.Duration]bool{limitQueue: true, 50 * time.Millisecond: false} {
		var q deepQueue
		now := time.Unix(1_800_000_000, 0)
		q.lane(now, 100*time.Millisecond)
		for range 10 {
			now = now.Add(100 * time.Millisecond)
			q.stretch(now, 180*time.Millisecond, room)
		}
		if q.deep(now) != want {
			t.Errorf("a queue of 80 ms, with room for %v: deep is %v", room, !want)
		}
	}
}
