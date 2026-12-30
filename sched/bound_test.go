package sched

import (
	"testing"
	"time"

	"github.com/pangeavpn/tectonic/lane"
)

// boundPath is a path in small steps: it carries rate bytes a second with a round trip of rtt, and what
// has arrived is only heard of after another batch. The session keeps on its way what the bound allows,
// up to most, as a BBR connection that would overdrive the path does.
type boundPath struct {
	rate, most float64
	rtt, batch time.Duration
	least      time.Duration // the least round trip the lanes report, if not rtt
	loss       float64
	untried    bool // no trial once the bound is on: only its openings can help

	g   Limiter
	now time.Time
	out float64
}

func newBoundPath(rate float64, rtt time.Duration) *boundPath {
	return &boundPath{rate: rate, most: 3 * rate * rtt.Seconds(), rtt: rtt, now: time.Unix(1_800_000_000, 0), g: Limiter{Bound: true}}
}

// run lets d go by and returns the rate delivered and the longest queue, as time at the path's rate.
func (p *boundPath) run(d time.Duration) (rate float64, queue time.Duration) {
	const step = 5 * time.Millisecond
	least := p.least
	if least == 0 {
		least = p.rtt
	}
	var total float64
	for end := p.now.Add(d); p.now.Before(end); p.now = p.now.Add(step) {
		if t := &p.g.bound.trial; p.untried && t.on {
			t.up, t.n, t.row = 0, 0, 0
		}
		got := min(p.rate, p.out/(p.rtt+p.batch).Seconds()) * step.Seconds()
		was := p.out
		p.out -= got
		total += got
		// It fills up at up to twice the path's rate, as long as there is room.
		var sent float64
		for sent < 2*p.rate*step.Seconds() && p.out < p.most && p.g.Wait(p.now, false) == 0 {
			sent += 1448
			p.out += 1448
			p.g.bound.out.Add(1448)
		}
		p.g.bound.out.Add(-int64(sent/1448) * 1448) // the report below has it
		p.g.Report(p.now, lane.Progress{
			Sent: uint64(sent), Resent: uint64(sent * p.loss), Delivered: uint64(got),
			RTT: p.rtt, MinRTT: least, Outstanding: int64(p.out) - int64(was),
		})
		queue = max(queue, time.Duration((p.out/p.rate-(p.rtt+p.batch).Seconds())*float64(time.Second)))
	}
	return total / d.Seconds(), queue
}

// bound has the session find out what the path carries, until there is a bound.
func (p *boundPath) bound(t *testing.T) {
	t.Helper()
	for range 100 {
		if p.g.Stats().Bound > 0 {
			return
		}
		p.run(100 * time.Millisecond)
	}
	t.Fatalf("no bound after 10 s, %+v", p.g.Stats())
}

// pause has what is on its way arrive, and then nothing happen for d.
func (p *boundPath) pause(d time.Duration) {
	p.g.Report(p.now, lane.Progress{Delivered: uint64(p.out), RTT: p.rtt, MinRTT: p.rtt, Outstanding: -int64(p.out)})
	p.out, p.now = 0, p.now.Add(d)
}

func TestBoundKeepsTheQueueShort(t *testing.T) {
	p := newBoundPath(25e6, 15*time.Millisecond)
	if p.run(200 * time.Millisecond); p.g.Stats().Bound != 0 {
		t.Fatal("bound before the session had found out what the path carries")
	}
	p.bound(t)
	p.run(time.Second)
	// Between two openings.
	for !p.g.bound.opened.IsZero() {
		p.run(10 * time.Millisecond)
	}
	want := p.rate * (p.rtt + boundMargin).Seconds()
	if got := float64(p.g.Stats().Bound); got < 0.9*want || got > 1.1*want {
		t.Fatalf("bound at %.0f bytes, want about %.0f", got, want)
	}
	p.run(100 * time.Millisecond)
	if rate, queue := p.run(time.Second); rate < 0.99*p.rate || queue > boundMargin*5/4 {
		t.Fatalf("carried %.1f of %.1f MB/s with a queue of %v", rate/1e6, p.rate/1e6, queue)
	}
}

// The bound never holds a lane that has nothing on its way: it would hear of no room until another lane's
// acknowledgements, and a session whose count is wrong would stop for good.
func TestBoundLetsAnEmptyLaneSend(t *testing.T) {
	p := newBoundPath(25e6, 15*time.Millisecond)
	p.bound(t)
	p.g.bound.out.Store(1 << 30)
	if busy, empty := p.g.Wait(p.now, false), p.g.Wait(p.now, true); busy == 0 || empty != 0 {
		t.Fatalf("a busy lane waits %v and an empty one %v", busy, empty)
	}
}

func TestBoundIsOffUnlessAskedFor(t *testing.T) {
	for _, asked := range []bool{false, true} {
		p := newBoundPath(25e6, 15*time.Millisecond)
		p.g.Bound = asked
		p.run((trialWatch + 2) * time.Second)
		if s := p.g.Stats(); (s.Bound > 0) != asked || !asked && p.out < 0.9*p.most {
			t.Errorf("asked for: %v, and %+v with %.0f of %.0f bytes on their way", asked, s, p.out, p.most)
		}
	}
}

// A line that carries less in the evening: the bound follows once the old rate is forgotten.
func TestBoundFollowsThePath(t *testing.T) {
	p := newBoundPath(35e6, 15*time.Millisecond)
	p.untried = true
	p.bound(t)
	p.run(time.Second)
	high := p.g.Stats().Bound
	p.rate = 20e6
	p.run((boundMemory + 1) * time.Second)
	low := float64(p.g.Stats().Bound)
	if want := p.rate * (p.rtt + boundMargin).Seconds(); low > boundOpen*want*1.05 || low >= float64(high) {
		t.Fatalf("bound at %.0f after the rate fell, from %d; want about %.0f", low, high, want)
	}
	// And back up, without waiting for anything to be forgotten.
	p.rate, p.most = 35e6, 3*35e6*0.015
	p.run(5 * time.Second)
	if rate, _ := p.run(time.Second); rate < 0.95*p.rate {
		t.Fatalf("carried %.1f of %.1f MB/s after the rate rose", rate/1e6, p.rate/1e6)
	}
}

// Acknowledgements that come 60 ms late in batches: the margin it starts with would hold the session far
// under what the path carries, and lower itself from there.
func TestBoundWidensWhereItHoldsTheSessionBack(t *testing.T) {
	p := newBoundPath(25e6, 15*time.Millisecond)
	p.untried = true
	p.bound(t)
	p.batch, p.most = 60*time.Millisecond, 3*25e6*0.075
	p.run(40 * time.Second)
	if rate, _ := p.run(10 * time.Second); rate < 0.9*p.rate || p.g.Stats().Widened == 0 {
		t.Fatalf("carried %.1f of %.1f MB/s, margin %v, %+v", rate/1e6, p.rate/1e6, p.g.bound.margin, p.g.Stats())
	}
}

func TestBoundIgnoresLoss(t *testing.T) {
	clean, lossy := newBoundPath(5e6, 150*time.Millisecond), newBoundPath(5e6, 150*time.Millisecond)
	lossy.loss = 0.04
	clean.run(12 * time.Second)
	lossy.run(12 * time.Second)
	if a, b := clean.g.Stats().Bound, lossy.g.Stats().Bound; a != b || a == 0 {
		t.Fatalf("bound at %d with loss and %d without", b, a)
	}
}

// What a session did before a long pause says little about the path after it.
func TestBoundGoesWithAPause(t *testing.T) {
	p := newBoundPath(25e6, 15*time.Millisecond)
	p.bound(t)
	p.now = p.now.Add((boundMemory + 1) * time.Second)
	if p.run(200 * time.Millisecond); p.g.Stats().Bound != 0 {
		t.Fatalf("still bound at %d bytes after a pause", p.g.Stats().Bound)
	}
}

// The same on slower lines, where the bound is at its floor: opening it has to let more through than that.
func TestBoundWidensAtItsFloor(t *testing.T) {
	for _, rate := range []float64{4e6, 5e6, 6.25e6} {
		p := newBoundPath(rate, 15*time.Millisecond)
		p.untried = true
		p.bound(t)
		p.batch, p.most = 60*time.Millisecond, 3*rate*0.075
		p.run(50 * time.Second)
		if got, _ := p.run(10 * time.Second); got < 0.8*p.rate {
			t.Errorf("carried %.1f of %.1f MB/s, %+v", got/1e6, p.rate/1e6, p.g.Stats())
		}
	}
}

// A route that has become longer under the lanes, whose kernels go on reporting the least they ever saw.
func TestBoundOutlivesARouteThatGrew(t *testing.T) {
	p := newBoundPath(12.5e6, 20*time.Millisecond)
	p.bound(t)
	p.least, p.rtt, p.most = p.rtt, 100*time.Millisecond, 3*12.5e6*0.1
	p.run(40 * time.Second)
	if got, _ := p.run(20 * time.Second); got < 0.8*p.rate {
		t.Fatalf("carried %.1f of %.1f MB/s, %+v", got/1e6, p.rate/1e6, p.g.Stats())
	}
}

// Acknowledgements so late that no margin the bound allows itself is enough.
func TestBoundStandsDownWhereItsMarginCannotGrow(t *testing.T) {
	for _, c := range []struct{ rtt, batch time.Duration }{
		{200 * time.Millisecond, 200 * time.Millisecond},
		{20 * time.Millisecond, 180 * time.Millisecond},
	} {
		p := newBoundPath(6.25e6, c.rtt)
		p.untried = true
		p.batch, p.most = c.batch, 3*6.25e6*(c.rtt+c.batch).Seconds()
		p.run(60 * time.Second)
		if got, _ := p.run(3 * time.Minute); got < 0.85*p.rate || p.g.Stats().Rested == 0 {
			t.Errorf("%v: carried %.1f of %.1f MB/s, %+v", c, got/1e6, p.rate/1e6, p.g.Stats())
		}
	}
}

// Someone at home starts an upload, and every acknowledgement waits behind it for longer than any margin covers.
// The kernels go on reporting the least round trip they ever saw. Here what is sent comes back after exactly a
// round trip, so that a session held too low sends one burst in each.
func TestBoundMakesWayForARoundTripItCannotCover(t *testing.T) {
	const (
		rate = 12.5e6
		step = 5 * time.Millisecond
		kept = 15 * time.Millisecond
	)
	type ack struct {
		at time.Time
		n  int
	}
	for _, extra := range []time.Duration{0, 200 * time.Millisecond, 300 * time.Millisecond, 500 * time.Millisecond} {
		var line []ack
		var out, queue, late int
		g := Limiter{Bound: true}
		now := time.Unix(1_800_000_000, 0)
		perStep := int(rate * step.Seconds())
		for i := range 8000 { // 40 s: the round trip grows after 10, and the last 10 count
			rtt := kept
			if i >= 2000 {
				rtt += extra
			}
			got, sent := 0, 0
			for len(line) > 0 && !line[0].at.After(now) {
				got += line[0].n
				line = line[1:]
			}
			out -= got
			g.Report(now, lane.Progress{Delivered: uint64(got), RTT: rtt, MinRTT: kept, Outstanding: -int64(got)})
			for sent < 2*perStep && float64(out) < 2.5*rate*rtt.Seconds() && g.Wait(now, false) == 0 {
				sent += 1448
				out += 1448
				g.Report(now, lane.Progress{Sent: 1448, RTT: rtt, MinRTT: kept, Outstanding: 1448})
			}
			queue += sent
			if n := min(queue, perStep); n > 0 {
				queue -= n
				line = append(line, ack{now.Add(rtt), n})
			}
			if i >= 6000 {
				late += got
			}
			now = now.Add(step)
		}
		st := g.Stats()
		if share := float64(late) / (rate * 10); share < 0.9 {
			t.Errorf("+%v: carried %.2f of the line, %+v", extra, share, st)
		}
		if (st.GaveWay > 0) != (extra > 0) || st.Rested > 0 {
			t.Errorf("+%v: %+v", extra, st)
		}
	}
}

// The same with a rise of 50 to 110 ms, for a session that sends no faster than it has seen the path deliver, as
// BBR does: what a moment without the bound lets through is no sign to it that the path has more.
func TestBoundMakesWayForASenderThatPaces(t *testing.T) {
	const (
		rate = 12.5e6
		step = 5 * time.Millisecond
		kept = 45 * time.Millisecond
	)
	type ack struct {
		at time.Time
		n  int
	}
	for _, extra := range []time.Duration{0, 50 * time.Millisecond, 75 * time.Millisecond, 110 * time.Millisecond} {
		var line []ack
		var got []float64 // in each step
		var late, credit float64
		var out, queue int
		perStep := rate * step.Seconds()
		pace := 2 * perStep
		g := Limiter{Bound: true}
		now := time.Unix(1_800_000_000, 0)
		for i := range 8000 { // 40 s: the round trip grows after 10, and the last 20 count
			rtt := kept
			if i >= 2000 {
				rtt += extra
			}
			n := 0
			for len(line) > 0 && !line[0].at.After(now) {
				n += line[0].n
				line = line[1:]
			}
			out -= n
			got = append(got, float64(n))
			// The pace is the most it has delivered over one of the last ten round trips. Of every eight, one
			// goes a quarter faster and the next a quarter slower.
			if trip := int(rtt / step); i > 10*trip && i%trip == 0 {
				pace = 0
				for k := range 10 {
					var sum float64
					for _, n := range got[len(got)-(k+1)*trip : len(got)-k*trip] {
						sum += n
					}
					pace = max(pace, sum/float64(trip))
				}
				pace *= []float64{1.25, 0.75, 1, 1, 1, 1, 1, 1}[i/trip%8]
			}
			g.Report(now, lane.Progress{Delivered: uint64(n), RTT: rtt, MinRTT: kept, Outstanding: -int64(n)})
			credit = min(credit+pace, 4*pace)
			for credit >= 1448 && float64(out) < 3*rate*rtt.Seconds() && g.Wait(now, false) == 0 {
				credit -= 1448
				out += 1448
				queue += 1448
				g.Report(now, lane.Progress{Sent: 1448, RTT: rtt, MinRTT: kept, Outstanding: 1448})
			}
			if n := min(queue, int(perStep)); n > 0 {
				queue -= n
				line = append(line, ack{now.Add(rtt), n})
			}
			if i >= 4000 {
				late += float64(n)
			}
			now = now.Add(step)
		}
		st := g.Stats()
		if share := late / (rate * 20); share < 0.95 {
			t.Errorf("+%v: carried %.2f of the line, %+v", extra, share, st)
		}
		if (st.GaveWay > 0) != (extra > 0) || st.Rested > 0 {
			t.Errorf("+%v: %+v", extra, st)
		}
	}
}

// On a long path half a round trip of queue is the bound's own.
func TestBoundStaysOnALongPath(t *testing.T) {
	for _, rtt := range []time.Duration{150 * time.Millisecond, 250 * time.Millisecond} {
		g := Limiter{Bound: true}
		now := time.Unix(1_800_000_000, 0)
		g.bound.out.Store(1 << 20)
		for range 1600 { // of 5 ms
			now = now.Add(5 * time.Millisecond)
			g.bound.reached.Store(true)
			g.Report(now, lane.Progress{Sent: 60_000, Delivered: 60_000, RTT: rtt * 3 / 2, MinRTT: rtt})
		}
		if s := g.Stats(); s.Bound == 0 || s.Rested != 0 || s.GaveWay != 0 {
			t.Errorf("%v: %+v", rtt, s)
		}
	}
}

// A single opening that shows more is often chance, after a rest as well.
func TestBoundTakesTwoOpeningsToStandDownAgain(t *testing.T) {
	p := newBoundPath(6.25e6, 100*time.Millisecond)
	p.untried = true
	p.batch, p.most = 200*time.Millisecond, 3*6.25e6*0.3
	for range 600 {
		if p.g.Stats().Rested > 0 {
			break
		}
		p.run(100 * time.Millisecond)
	}
	if p.g.Stats().Rested != 1 {
		t.Fatalf("%+v, want it to have stood down once", p.g.Stats())
	}
	// The cause is gone, and the first opening after the rest shows more by chance.
	p.batch, p.most = 0, 3*6.25e6*0.1
	for i := 0; p.g.bound.opened.IsZero(); i++ {
		if i > 12000 {
			t.Fatal("no opening after the rest")
		}
		p.run(5 * time.Millisecond)
	}
	p.rate *= 1.15
	for !p.g.bound.opened.IsZero() {
		p.run(5 * time.Millisecond)
	}
	p.rate /= 1.15
	p.run(time.Second)
	if s := p.g.Stats(); s.Rested > 1 || s.Bound == 0 {
		t.Fatalf("%+v after one opening that showed more", s)
	}
}

// A radio that is away for a moment hands over what it held faster than the path carries. The bound must not
// take that for the path's rate, nor for a session that has just found more room.
func TestBoundTakesNoRateFromABacklog(t *testing.T) {
	const rate, rtt, n = 12.5e6, 50 * time.Millisecond, 62_500 // n in 5 ms
	g := Limiter{Bound: true}
	now := time.Unix(1_800_000_000, 0)
	held, off := 0, 0
	for i := range 3100 { // of 5 ms
		now = now.Add(5 * time.Millisecond)
		if i >= 1400 && i%700 < 20 { // away for 100 ms
			held += n
			continue
		}
		back := min(held, 3*n)
		held -= back
		p := lane.Progress{Sent: uint64(n + back), Delivered: uint64(n + back), RTT: rtt, MinRTT: rtt, Since: time.Millisecond}
		if i == 0 {
			p.Outstanding = 937_500
		}
		g.Report(now, p)
		if i > 1300 && g.Stats().Bound == 0 {
			off++
		}
	}
	if got, want := float64(g.Stats().Bound), rate*(rtt+boundMargin).Seconds(); got > 1.15*want || off > 0 {
		t.Fatalf("bound at %.0f bytes, want about %.0f; off for %d steps", got, want, off)
	}
}

// Bursts with nothing on its way between them: the pause before a burst is not the path's doing.
func TestBoundKeepsTheRateOfShortBursts(t *testing.T) {
	p := newBoundPath(12.5e6, 50*time.Millisecond)
	p.bound(t)
	for range 20 {
		p.pause(1300 * time.Millisecond)
		p.run(200 * time.Millisecond)
	}
	if got, want := float64(p.g.Stats().Bound), 0.9*p.rate*(p.rtt+boundMargin).Seconds(); got < want {
		t.Fatalf("bound at %.0f bytes after short bursts, want at least %.0f", got, want)
	}
}

// Video and pages come in bursts. An opening judged against the start of a burst, or against the pause
// before it, says nothing about the margin.
func TestBoundDoesNotWidenForBursts(t *testing.T) {
	for phase := range 8 {
		p := newBoundPath(12.5e6, 15*time.Millisecond)
		p.untried = true
		p.bound(t)
		p.pause(3360 * time.Millisecond)
		most := p.most
		for range 15 {
			for _, f := range []float64{0.1, 0.25, 0.5} { // the TCP inside starts slowly
				p.most = f * most / 3
				p.run(45 * time.Millisecond)
			}
			p.most = most
			p.run(640*time.Millisecond + time.Duration(phase)*85*time.Millisecond)
			p.pause(3360 * time.Millisecond)
		}
		if s := p.g.Stats(); s.Widened != 0 || s.Bound == 0 || p.g.bound.margin != boundMargin {
			t.Errorf("phase %d: margin %v after bursts on a clean line, %+v", phase, p.g.bound.margin, s)
		}
	}
}

// A shortfall too small to show in an opening must not add to itself between two of them.
func TestBoundRemembersWhatAnOpeningShowed(t *testing.T) {
	p := newBoundPath(12.5e6, 15*time.Millisecond)
	p.untried = true
	p.batch, p.most = 24*time.Millisecond, 3*12.5e6*0.039
	p.bound(t)
	p.run(4 * time.Second)
	for i := range 40 {
		if got, _ := p.run(time.Second); got < 0.85*p.rate {
			t.Fatalf("second %d: carried %.1f of %.1f MB/s, %+v", i, got/1e6, p.rate/1e6, p.g.Stats())
		}
	}
}

// While a session changes from the CDN to direct lanes, its lanes end in different places: the CDN's edge is
// next to the node.
func TestBoundFitsTheLongerOfTwoPaths(t *testing.T) {
	g := Limiter{Bound: true}
	now := time.Unix(1_800_000_000, 0)
	lanes := []struct {
		rate float64
		rtt  time.Duration
	}{{1.25e6, 2 * time.Millisecond}, {12.5e6, 150 * time.Millisecond}}
	var need float64 // with no queue at all
	for _, l := range lanes {
		need += l.rate * l.rtt.Seconds()
	}
	g.bound.out.Store(int64(need))
	for range 1600 { // of 5 ms
		now = now.Add(5 * time.Millisecond)
		for _, l := range lanes {
			n := uint64(l.rate * 0.005)
			g.Report(now, lane.Progress{Sent: n, Delivered: n, RTT: l.rtt, MinRTT: l.rtt})
		}
	}
	if got := float64(g.Stats().Bound); got < need || got > 1.6*need {
		t.Fatalf("bound at %.0f bytes, and the lanes need %.0f", got, need)
	}
}

// The bound makes room at once for acknowledgements that are seen to come in batches, each read in several
// parts, and not for a radio link that stops for a moment now and then, or for a lane that is seldom read.
func TestBoundMakesRoomForBatches(t *testing.T) {
	const rate, rtt = 5e6, 30 * time.Millisecond
	// Batches every so often, seen by readings a millisecond apart, or only when they are due.
	run := func(every func(n int) time.Duration, seldom bool) float64 {
		g := Limiter{Bound: true}
		now := time.Unix(1_800_000_000, 0)
		g.bound.out.Store(1 << 20)
		for n := 0; now.Before(time.Unix(1_800_000_013, 0)); n++ {
			d, since, parts := every(n), time.Millisecond, 4
			if now = now.Add(d); seldom {
				since, parts = d, 1
			}
			for i := range parts {
				part := uint64(rate * d.Seconds() / float64(parts))
				g.Report(now.Add(time.Duration(i)*time.Millisecond), lane.Progress{Sent: part, Delivered: part, RTT: rtt, MinRTT: rtt, Since: since})
			}
		}
		if g.Stats().Bound == 0 {
			t.Error("no bound")
		}
		return float64(g.Stats().Bound)
	}
	is := func(d time.Duration) func(int) time.Duration { return func(int) time.Duration { return d } }
	if got := run(is(50*time.Millisecond), false); got < rate*0.075 || got > rate*0.090 {
		t.Errorf("bound at %.0f bytes with batches 50 ms apart, want about %.0f", got, rate*0.080)
	}
	steady := run(is(5*time.Millisecond), false)
	if got := run(is(50*time.Millisecond), true); got > 1.05*steady {
		t.Errorf("bound at %.0f bytes on a lane read every 50 ms, and %.0f on one read every millisecond", got, steady)
	}
	if got := run(func(n int) time.Duration {
		if n%400 == 399 {
			return 150 * time.Millisecond
		}
		return 5 * time.Millisecond
	}, false); got > 1.05*steady {
		t.Errorf("bound at %.0f bytes on a path that stops now and then, and %.0f on one that doesn't", got, steady)
	}
}

// A network that caps each connection is why a session has many lanes. Each needs room for what its kernel holds
// unsent, which on a slow lane is more than what is on its way.
func TestBoundLeavesRoomForManySlowLanes(t *testing.T) {
	g := Limiter{Bound: true}
	now := time.Unix(1_800_000_000, 0)
	const lanes = 8
	for i := range 1600 { // of 5 ms
		now = now.Add(5 * time.Millisecond)
		for range lanes {
			p := lane.Progress{Sent: 2_500, Delivered: 2_500, RTT: 50 * time.Millisecond, MinRTT: 50 * time.Millisecond}
			if i == 0 {
				p.Outstanding, p.Lanes = 65_000, 1
			}
			g.Report(now, p)
		}
	}
	if got := g.Stats().Bound; got < lanes*boundLane {
		t.Fatalf("bound at %d bytes for %d lanes", got, lanes)
	}
	// They go again, and their room with them.
	for range lanes - 2 {
		g.Report(now, lane.Progress{Outstanding: -65_000, Lanes: -1})
	}
	for range 100 {
		now = now.Add(5 * time.Millisecond)
		g.Report(now, lane.Progress{Sent: 5_000, Delivered: 5_000, RTT: 50 * time.Millisecond, MinRTT: 50 * time.Millisecond})
	}
	if got := g.Stats().Bound; got >= lanes*boundLane {
		t.Fatalf("still bound at %d bytes with two lanes", got)
	}
}

// A lane that joins a download has only seen the path with the session's own queue on it. If that counted as
// the path's round trip, the bound would grow with every lane that is replaced.
func TestBoundKnowsItsOwnQueueInANewLanesRoundTrip(t *testing.T) {
	g := Limiter{Bound: true}
	now := time.Unix(1_800_000_000, 0)
	g.bound.out.Store(1 << 20)
	for range 1600 { // of 5 ms
		now = now.Add(5 * time.Millisecond)
		for _, rtt := range []time.Duration{15 * time.Millisecond, 34 * time.Millisecond} {
			g.Report(now, lane.Progress{Sent: 60_000, Delivered: 60_000, RTT: 35 * time.Millisecond, MinRTT: rtt})
		}
	}
	if got, want := float64(g.Stats().Bound), 24e6*0.035; got > 1.02*want {
		t.Fatalf("bound at %.0f bytes, want %.0f", got, want)
	}
}

// A lane left behind on Wi-Fi goes on sending its last segments again. Its round trip says nothing about the
// mobile path the others are on, not even that it is longer than it need be.
func TestBoundTakesNoRoundTripFromALaneThatDeliversNothing(t *testing.T) {
	g := Limiter{Bound: true}
	now := time.Unix(1_800_000_000, 0)
	run := func(d time.Duration, rate float64, rtt time.Duration, dead bool) {
		for i := range int(d / (5 * time.Millisecond)) {
			now = now.Add(5 * time.Millisecond)
			n := uint64(rate * 0.005)
			g.Report(now, lane.Progress{Sent: n, Delivered: n, RTT: rtt, MinRTT: rtt})
			if dead && i%200 == 0 {
				g.Report(now, lane.Progress{Sent: 1448, Resent: 1448, RTT: 35 * time.Millisecond, MinRTT: 15 * time.Millisecond})
			}
		}
	}
	g.bound.out.Store(1 << 20)
	run(2*time.Second, 12.5e6, 15*time.Millisecond, false)
	// Until nobody remembers the old path any more, the new one looks like the old with a deep queue.
	run(nearestFor+deepFor+(trialWatch+2)*time.Second, 12.5e6, 90*time.Millisecond, true)
	if got, need := float64(g.Stats().Bound), 12.5e6*0.090; got < need {
		t.Fatalf("bound at %.0f bytes, and the path alone holds %.0f, %+v", got, need, g.Stats())
	}
}
