package sched

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/pangeavpn/tectonic/shape"
)

// idleTimings is a profile whose tunnel is idle after idleAfter and closes
// its last lane a fixed hold later, and does not reopen within a test.
func idleTimings(t *testing.T, idleAfter, hold time.Duration) *shape.Set {
	return testProfiles(t, func(p *shape.Profile) {
		p.IdleAfter = shape.Duration(idleAfter)
		p.IdleClose = shape.DurationRange{Min: shape.Duration(hold), Max: shape.Duration(hold)}
		p.IdleReopen = shape.DurationRange{Min: shape.Duration(time.Minute), Max: shape.Duration(time.Minute)}
	})
}

// The pool does not shrink to one lane the instant the tunnel goes idle,
// which put a connection's close at the same offset from the last traffic
// in every session. The moment is drawn for each idle period, between the
// tunnel going idle and its last lane closing.
func TestPoolIdleShrinkIsDrawnPerIdlePeriod(t *testing.T) {
	const (
		idleAfter = 100 * time.Millisecond
		hold      = 800 * time.Millisecond
		sessions  = 16
	)
	type result struct {
		shrink, closed time.Duration // since the session's last real traffic
		err            string
	}
	profiles := idleTimings(t, idleAfter, hold)
	results := make(chan result, sessions)
	fastTicks(t) // once, before any pool runs: the pools read it
	for range sessions {
		d := newFakeDialer()
		d.welcome = 1
		start := time.Now() // a new pool counts as active from here
		p := NewPool(PoolConfig{Dial: d.dial, Profiles: profiles})
		t.Cleanup(func() { p.Close() })
		go func() {
			var lanes [2]*fakeLane
			for i := range lanes {
				select {
				case lanes[i] = <-d.lanes:
				case <-time.After(5 * time.Second):
					results <- result{err: "no lane dialed"}
					return
				}
			}
			var r result
			for r.closed == 0 {
				n := 0
				for _, l := range lanes {
					if l.wasRetired() {
						n++
					}
				}
				el := time.Since(start)
				if n >= 1 && r.shrink == 0 {
					r.shrink = el
				}
				if n == 2 {
					r.closed = el
				}
				if el > 10*time.Second {
					r.err = fmt.Sprintf("%d lanes retired after %v", n, el)
					break
				}
				time.Sleep(2 * time.Millisecond)
			}
			results <- r
		}()
	}
	var shrinks []time.Duration
	for range sessions {
		r := <-results
		if r.err != "" {
			t.Fatal(r.err)
		}
		if r.shrink < idleAfter {
			t.Errorf("shrank to one lane after %v, before the tunnel was idle (%v)", r.shrink, idleAfter)
		}
		if r.closed < idleAfter+hold {
			t.Errorf("last lane closed after %v, want %v", r.closed, idleAfter+hold)
		}
		if r.shrink > r.closed {
			t.Errorf("shrank after %v, later than the last lane closed (%v)", r.shrink, r.closed)
		}
		shrinks = append(shrinks, r.shrink.Round(time.Millisecond))
	}
	slices.Sort(shrinks)
	t.Logf("shrank to one lane after: %v", shrinks)
	// Sixteen draws over 800 ms fall within 250 ms of each other about once
	// in two million runs. The fixed timer put them all within a tick.
	if spread := shrinks[len(shrinks)-1] - shrinks[0]; spread < 250*time.Millisecond {
		t.Fatalf("every session shrank within %v of the same moment: %v", spread, shrinks)
	}
}

// Keeping its lanes for a while into an idle period does not make the pool
// treat the tunnel as active: a lane whose lifetime ends then is not
// replaced, as before.
func TestPoolDoesNotChurnWhileItWaitsToShrink(t *testing.T) {
	d := newFakeDialer()
	d.welcome = 1
	newTestPool(t, d, PoolConfig{
		Profiles: idleTimings(t, 100*time.Millisecond, 600*time.Millisecond),
		Churn: Churn{
			LifetimeMedian: 300 * time.Millisecond, LifetimeMin: 300 * time.Millisecond, LifetimeMax: 300 * time.Millisecond,
			Lead: 50 * time.Millisecond, Overlap: 40 * time.Millisecond,
		},
	})
	l1, l2 := d.next(t), d.next(t)
	// Both lanes are due for replacement 250 ms in, when the tunnel has
	// been idle for 150 ms and may hold both for up to 700 ms.
	d.none(t, 900*time.Millisecond)
	deadline := time.Now().Add(2 * time.Second)
	for !l1.wasRetired() || !l2.wasRetired() {
		if time.Now().After(deadline) {
			t.Fatalf("lanes not closed once idle: retired %v %v", l1.wasRetired(), l2.wasRetired())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// While it waits to shrink the pool keeps what it has: a lane that dies
// then is not replaced, since one lane is all an idle tunnel wants.
func TestPoolOpensNoLaneWhileItWaitsToShrink(t *testing.T) {
	d := newFakeDialer()
	d.welcome = 1
	newTestPool(t, d, PoolConfig{Profiles: idleTimings(t, 50*time.Millisecond, 2*time.Second)})
	l1, l2 := d.next(t), d.next(t)
	time.Sleep(100 * time.Millisecond) // idle now
	// The older lane is the one a shrink would have retired, so it dying
	// leaves the pool one lane whether or not it has shrunk yet.
	l1.end(errors.New("reset"))
	d.none(t, 400*time.Millisecond)
	if l2.wasRetired() {
		t.Fatal("the remaining lane was retired with the idle period still running")
	}
}

// The pool acts at the moment it drew, not on its next tick after it: ticks
// keep time from the pool's last event, so closes rounded to them would
// share a half-second grid.
func TestPoolShrinksAtTheMomentDrawnNotOnTheTickAfter(t *testing.T) {
	const (
		sessions = 6
		late     = 100 * time.Millisecond // against a 500 ms tick
	)
	if activeTick < 4*late {
		t.Fatalf("activeTick is %v; this test needs the pool's real tick", activeTick)
	}
	profiles := idleTimings(t, 50*time.Millisecond, 600*time.Millisecond)
	results := make(chan string, sessions)
	for range sessions {
		d := newFakeDialer()
		d.welcome = 1
		p := NewPool(PoolConfig{Dial: d.dial, Profiles: profiles})
		t.Cleanup(func() { p.Close() })
		l1, l2 := d.next(t), d.next(t)
		drawn := make(chan time.Time, 1)
		p.post(func() { drawn <- time.Unix(0, p.lastActive.Load()).Add(p.idleShrink) })
		due := <-drawn
		go func() {
			for !l1.wasRetired() && !l2.wasRetired() {
				if time.Since(due) > 5*time.Second {
					results <- "the pool never shrank"
					return
				}
				time.Sleep(time.Millisecond)
			}
			if el := time.Since(due); el < -5*time.Millisecond || el > late {
				results <- fmt.Sprintf("shrank %v after the moment drawn", el)
				return
			}
			results <- ""
		}()
	}
	for range sessions {
		if msg := <-results; msg != "" {
			t.Error(msg)
		}
	}
}

// While WireGuard sends keepalives it wants to be reached, and the node cannot dial a client: an idle
// tunnel's last lane then closes only once another has taken over. No lane stays open for long either.
func TestPoolReplacesAnIdleLaneBeforeItCloses(t *testing.T) {
	d := newFakeDialer()
	d.welcome = 1
	p := newTestPool(t, d, PoolConfig{
		BaseLanes: 1,
		Profiles:  idleTimings(t, 100*time.Millisecond, 150*time.Millisecond),
		Churn:     Churn{Overlap: 20 * time.Millisecond, MaxOverlap: 100 * time.Millisecond},
	})
	lanes := []*fakeLane{d.next(t)}
	opened := []time.Time{time.Now()}
	for start := time.Now(); time.Since(start) < 2*time.Second; time.Sleep(2 * time.Millisecond) {
		p.Send(keepalive())
		select {
		case l := <-d.lanes:
			if l.req.Reason != "idle" || !l.req.Join {
				t.Fatalf("lane %d was dialed with %+v", len(lanes)+1, l.req)
			}
			lanes, opened = append(lanes, l), append(opened, time.Now())
		default:
		}
		up := 0
		for i, l := range lanes {
			if !l.wasRetired() {
				up++
				if age := time.Since(opened[i]); age > time.Second {
					t.Fatalf("an idle lane is still open after %v", age)
				}
			}
		}
		if up == 0 {
			t.Fatalf("no lane open %v in, after %d lanes", time.Since(start), len(lanes))
		}
	}
	if len(lanes) < 4 || len(lanes) > 9 {
		t.Fatalf("%d lanes in 2 s, want one about every 250 ms or a little more", len(lanes))
	}
}

// An idle lane's successor logs in at a drawn moment, and the lane itself must not then close at the same
// offset from it every time: nothing else happens on an idle tunnel to vary that.
func TestPoolClosesAnIdleLaneAtADrawnMoment(t *testing.T) {
	const (
		sessions = 16
		overlap  = 50 * time.Millisecond
		most     = 1200 * time.Millisecond
	)
	profiles := idleTimings(t, 50*time.Millisecond, 100*time.Millisecond)
	results := make(chan time.Duration, sessions)
	for range sessions {
		d := newFakeDialer()
		d.welcome = 1
		p := NewPool(PoolConfig{
			Dial: d.dial, Profiles: profiles, BaseLanes: 1,
			Churn: Churn{Overlap: overlap, MaxOverlap: most},
		})
		t.Cleanup(func() { p.Close() })
		go func() {
			old := <-d.lanes
			for {
				p.Send(keepalive())
				select {
				case <-d.lanes:
					start := time.Now()
					for !old.wasRetired() && time.Since(start) < 10*time.Second {
						time.Sleep(time.Millisecond)
					}
					results <- time.Since(start).Round(time.Millisecond)
					return
				case <-time.After(20 * time.Millisecond):
				}
			}
		}()
	}
	var after []time.Duration
	for range sessions {
		after = append(after, <-results)
	}
	slices.Sort(after)
	t.Logf("the old lane closed after: %v", after)
	if after[0] < overlap {
		t.Errorf("a lane closed %v after its successor logged in, sooner than the overlap of %v", after[0], overlap)
	}
	if last := after[len(after)-1]; last > overlap+most+activeTick {
		t.Errorf("a lane was still open %v after its successor logged in", last)
	}
	// Sixteen draws over 1.2 s hardly ever fall within 400 ms of each other. Closes on the pool's tick
	// would, or would bunch on its half-second grid.
	if spread := after[len(after)-1] - after[0]; spread < 400*time.Millisecond {
		t.Errorf("every lane closed within %v of the same moment", spread)
	}
	onGrid := 0
	for _, a := range after {
		if off := a % activeTick; off < 20*time.Millisecond || off > activeTick-20*time.Millisecond {
			onGrid++
		}
	}
	if onGrid > sessions/2 {
		t.Errorf("%d of %d lanes closed on the pool's tick", onGrid, sessions)
	}
}

// A replacement that dies before it has taken over leaves the lane it was for in want of another.
func TestPoolReplacesALaneWhoseReplacementDied(t *testing.T) {
	d := newFakeDialer()
	d.welcome = 1
	p := newTestPool(t, d, PoolConfig{
		BaseLanes: 1,
		Profiles:  idleTimings(t, 50*time.Millisecond, 100*time.Millisecond),
		Churn:     Churn{Overlap: 500 * time.Millisecond, MaxOverlap: 500 * time.Millisecond},
	})
	old := d.next(t)
	next := func() *fakeLane {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
			p.Send(keepalive())
			select {
			case l := <-d.lanes:
				return l
			case <-time.After(20 * time.Millisecond):
			}
		}
		t.Fatal("no replacement was opened")
		return nil
	}
	next().end(errors.New("reset"))
	if old.wasRetired() {
		t.Fatal("the lane closed before its replacement had taken over")
	}
	if l := next(); l.req.Reason != "idle" {
		t.Fatalf("the second replacement was dialed with %+v", l.req)
	}
}

// If the replacement can't be dialed, the lane there is stays.
func TestPoolKeepsAnIdleLaneItCannotReplace(t *testing.T) {
	d := newFakeDialer()
	d.welcome = 1
	p := newTestPool(t, d, PoolConfig{BaseLanes: 1, Profiles: idleTimings(t, 50*time.Millisecond, 100*time.Millisecond)})
	l := d.next(t)
	d.mu.Lock()
	d.fail = 1 << 20
	d.mu.Unlock()
	for start := time.Now(); time.Since(start) < 800*time.Millisecond; time.Sleep(5 * time.Millisecond) {
		p.Send(keepalive())
		if l.wasRetired() {
			t.Fatalf("the only lane closed after %v with nothing to take over from it", time.Since(start))
		}
	}
	d.mu.Lock()
	failed := 1<<20 - d.fail
	d.mu.Unlock()
	if failed == 0 {
		t.Fatal("no replacement was tried")
	}
}
