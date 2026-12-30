package sched

import (
	"testing"
	"time"

	"github.com/pangeavpn/tectonic/lane"
)

// trialPath reports a session that gets what rate says, with a round trip that shows nothing.
type trialPath struct {
	g      Limiter
	now    time.Time
	on     bool // the bound is
	turned time.Time
	log    []string
}

func newTrialPath() *trialPath {
	p := &trialPath{g: Limiter{Bound: true}, now: time.Unix(1_800_000_000, 0)}
	p.turned = p.now
	p.g.Log = func(msg string, _ ...any) { p.log = append(p.log, msg) }
	p.g.bound.out.Store(1 << 20)
	return p
}

// run lets d go by. rate is in bytes a second, and is told how long the bound has been on, or gone.
func (p *trialPath) run(d time.Duration, rate func(on bool, since time.Duration) float64) {
	const step = 5 * time.Millisecond
	for end := p.now.Add(d); p.now.Before(end); {
		p.now = p.now.Add(step)
		if on := p.g.Stats().Bound > 0; on != p.on {
			p.on, p.turned = on, p.now
		}
		n := uint64(rate(p.on, p.now.Sub(p.turned)) * step.Seconds())
		p.g.Report(p.now, lane.Progress{Sent: n, Delivered: n, RTT: 35 * time.Millisecond, MinRTT: 15 * time.Millisecond})
	}
}

func (p *trialPath) count(msg string) (n int) {
	for _, m := range p.log {
		if m == msg {
			n++
		}
	}
	return n
}

const (
	trialOn   = "bound on"
	trialLook = "bound lets go for a trial"
	trialRest = "bound stands down"
)

// The session gives way while it is bound and wins its share back when it isn't, both over seconds, and the round
// trip never shows it.
func shareLost(free, bound float64) func(on bool, since time.Duration) float64 {
	return func(on bool, since time.Duration) float64 {
		from, to, takes := bound, free, 8.0
		if on {
			from, to, takes = free, bound, 4.0
		}
		return from + (to-from)*min(since.Seconds()/takes, 1)
	}
}

// Beside somebody else's download in a short queue the bound finds out what it costs, and stands down for longer
// each time.
func TestTrialFindsAShareLost(t *testing.T) {
	p := newTrialPath()
	rate := shareLost(10.6e6, 7.8e6)
	p.run(20*time.Second, rate)
	if p.count(trialOn) != 1 || p.count(trialLook) != 1 {
		t.Fatalf("%q in 20 s, want the bound on once and let go again", p.log)
	}

	on := 0
	for range 300 {
		if p.run(time.Second, rate); p.g.Stats().Bound > 0 {
			on++
		}
	}
	if s := p.g.Stats(); s.Rested < 3 || on > 30 {
		t.Fatalf("bound for %d of 300 s, %+v", on, s)
	}
}

// It waits for as long as the session goes on growing. A session that is held before has nothing to compare with.
func TestTrialWaitsUntilTheSessionHasItsShare(t *testing.T) {
	p := newTrialPath()
	start := p.now
	grow := func(bool, time.Duration) float64 { return 4e6 + min(p.now.Sub(start).Seconds(), 12)*0.6e6 }
	p.run(11*time.Second, grow)
	if p.g.Stats().Bound > 0 {
		t.Fatalf("bound on a session that is still growing: %q", p.log)
	}
	if p.run((trialWatch+3)*time.Second, grow); p.g.Stats().Bound == 0 {
		t.Fatal("no bound once it has stopped")
	}
}

// A line that carries less than it did is not the bound's doing: it comes back after a look.
func TestTrialKeepsTheBoundOnALineThatCarriesLess(t *testing.T) {
	p := newTrialPath()
	line := 25e6
	rate := func(bool, time.Duration) float64 { return line }
	p.run(10*time.Second, rate)
	line = 17e6
	p.run((trialSure+trialWatch+2)*time.Second, rate)
	if s := p.g.Stats(); s.Bound == 0 || s.Rested != 0 || p.count(trialLook) != 1 || p.count(trialOn) != 2 {
		t.Fatalf("%q, %+v", p.log, s)
	}
	// From then on it is measured against the new rate, and nothing is missing.
	p.run(3*time.Minute, rate)
	if s := p.g.Stats(); s.Bound == 0 || s.Rested != 0 || p.count(trialLook) != 5 {
		t.Fatalf("%q, %+v", p.log, s)
	}
}

// What the session got before may have been little for a reason of its own, so that nothing seems lost. The bound
// lets go in any case, soon at first and then more seldom.
func TestTrialLooksInAnyCase(t *testing.T) {
	p := newTrialPath()
	p.run(10*time.Second, func(bool, time.Duration) float64 { return 7.8e6 })
	if p.g.Stats().Bound == 0 {
		t.Fatal("no bound")
	}
	if p.run((trialFirst+16)*time.Second, shareLost(10.6e6, 7.8e6)); p.count(trialRest) != 1 {
		t.Fatalf("%q", p.log)
	}
	p = newTrialPath()
	var at []int // the seconds in which it let go
	for i := range 400 {
		p.run(time.Second, func(bool, time.Duration) float64 { return 12e6 })
		if n := p.count(trialLook); n > len(at) {
			at = append(at, i)
		}
	}
	if len(at) != 6 || p.g.Stats().Rested != 0 {
		t.Fatalf("let go after %v s, want six times", at)
	}
}

// A bound that does no harm for a while ends a row of rests: the other download has gone.
func TestTrialForgetsItsRests(t *testing.T) {
	p := newTrialPath()
	p.run(3*time.Minute, shareLost(10.6e6, 7.8e6))
	if p.g.Stats().Rested < 2 {
		t.Fatalf("%+v", p.g.Stats())
	}
	p.run(6*time.Minute, func(bool, time.Duration) float64 { return 12e6 })
	if s := p.g.Stats(); s.Rested != 0 || s.Bound == 0 {
		t.Fatalf("%+v", s)
	}
}

// A session that has more to do than when the bound came on is measured anew: what it got before says nothing.
func TestTrialStartsOverWhenTheSessionGrows(t *testing.T) {
	p := newTrialPath()
	// A stream. The bound lets go every trialLast seconds by now.
	p.run(150*time.Second, func(bool, time.Duration) float64 { return 1e6 })
	if p.g.Stats().Bound == 0 {
		t.Fatalf("no bound: %q", p.log)
	}
	// A download begins beside somebody else's.
	held := 0
	for ; p.g.Stats().Bound > 0 && held < 2*trialLast; held++ {
		p.run(time.Second, func(on bool, since time.Duration) float64 {
			if on {
				return 7.8e6
			}
			return 7.8e6 + 2.8e6*min(since.Seconds()/8, 1)
		})
	}
	if held > 5 {
		t.Fatalf("held at 7.8 instead of 10.6 MB/s for %d s", held)
	}
}

// A session that wins its share back slowly, and has lost no more than a seventh or a twelfth of it.
func TestTrialFindsAShareThatComesBackSlowly(t *testing.T) {
	const free = 10.6e6
	for _, lost := range []float64{free / 7, free / 12} {
		p := newTrialPath()
		p.run(time.Minute, func(on bool, since time.Duration) float64 {
			if on {
				return free - lost*min(since.Seconds()/4, 1)
			}
			return free - lost*(1-min(since.Seconds()/10, 1))
		})
		if p.count(trialRest) == 0 {
			t.Errorf("%.1f of %.1f MB/s lost: %q", lost/1e6, free/1e6, p.log)
		}
	}
}

// Somebody else's download begins when the bound has been on for longer than trialFirst.
func TestTrialFindsADownloadThatBeginsLate(t *testing.T) {
	p := newTrialPath()
	p.run(2*time.Minute, func(bool, time.Duration) float64 { return 12e6 })
	if s := p.g.Stats(); s.Bound == 0 || p.now.Sub(p.turned) < (trialFirst+2)*time.Second {
		t.Fatalf("want the bound on for a while: %+v, turned %v ago", s, p.now.Sub(p.turned))
	}
	began, share := p.now, 1.0
	for p.count(trialRest) == 0 {
		if p.now.Sub(began) > 45*time.Second {
			t.Fatalf("not found in 45 s: %q", p.log)
		}
		p.run(5*time.Millisecond, func(on bool, _ time.Duration) float64 {
			to := 7.5 / 12
			if on {
				to = 6.25 / 12
			}
			share += (to - share) * 0.005 / 2
			return 12e6 * share
		})
	}
}

// The line dips by a fifth for five seconds in forty, bound or not. Rests must not pile up for that.
func TestTrialOutlivesDips(t *testing.T) {
	p := newTrialPath()
	rate := func(bool, time.Duration) float64 {
		if p.now.Unix()%40 >= 35 {
			return 20e6
		}
		return 25e6
	}
	p.run(20*time.Minute, rate)
	on := 0
	for range 600 {
		if p.run(time.Second, rate); p.g.Stats().Bound > 0 {
			on++
		}
	}
	if on < 200 {
		t.Fatalf("bound for %d of 600 s, %+v", on, p.g.Stats())
	}
}

// Seconds from before a long pause say nothing about the next download, whatever the bound was doing then.
func TestTrialForgetsWhatCameBeforeALongPause(t *testing.T) {
	p := newTrialPath()
	for i := 0; p.g.Stats().Rested == 0; i++ {
		if i > 120 {
			t.Fatalf("never stood down: %q", p.log)
		}
		p.run(time.Second, shareLost(10.6e6, 7.8e6))
	}
	p.now = p.now.Add(10 * time.Minute) // the rest is over as well
	start, on := p.now, p.count(trialOn)
	p.run(500*time.Millisecond, func(bool, time.Duration) float64 { return 2e6 + 2e6*p.now.Sub(start).Seconds() })
	if p.g.Stats().Bound > 0 || p.count(trialOn) != on {
		t.Fatalf("bound half a second into a download that is still growing: %q", p.log)
	}
}

// The lanes run dry for a moment now and then in the middle of a download. That is no quiet spell.
func TestTrialGoesOnWhenTheLanesRunDry(t *testing.T) {
	p := newTrialPath()
	for range 6 * trialWatch / 5 {
		p.run(1300*time.Millisecond, func(bool, time.Duration) float64 { return 12e6 })
		p.g.Report(p.now, lane.Progress{Outstanding: -1 << 20})
		p.g.Report(p.now, lane.Progress{Outstanding: 1 << 20})
	}
	if p.run(3*time.Second, func(bool, time.Duration) float64 { return 12e6 }); p.g.Stats().Bound == 0 {
		t.Fatal("no bound")
	}
}

// A download that begins after a quiet spell begins slowly. That isn't the bound's doing.
func TestTrialLeavesOutQuietSpells(t *testing.T) {
	p := newTrialPath()
	steady := func(bool, time.Duration) float64 { return 12e6 }
	p.run((trialWatch+3)*time.Second, steady)
	if p.g.Stats().Bound == 0 {
		t.Fatal("no bound")
	}
	p.run(4*time.Second, func(bool, time.Duration) float64 { return 250e3 }) // a call
	start := p.now
	p.run((trialSure+2)*time.Second, func(bool, time.Duration) float64 { return 12e6 * min(p.now.Sub(start).Seconds(), 1) })
	if p.g.Stats().Bound == 0 || p.count(trialLook) != 0 {
		t.Fatalf("%q", p.log)
	}
}

// The line is shared from now on, and the bound costs less than a tenth there. Only a look in any case shows that,
// and it must not wait for the trialLast seconds that the quiet minutes before have earned.
func TestTrialLooksSoonOnceTheLineHasChanged(t *testing.T) {
	p := newTrialPath()
	p.run(2*time.Minute, func(bool, time.Duration) float64 { return 12e6 })
	if p.g.Stats().Bound == 0 || p.g.bound.trial.every != trialLast {
		t.Fatalf("want a bound that lets go every %d s: %+v, every %d", trialLast, p.g.Stats(), p.g.bound.trial.every)
	}
	// It lets go because the line carries less, comes on again, and lets go after trialFirst.
	p.run(30*time.Second, func(on bool, _ time.Duration) float64 {
		if on {
			return 7.0e6
		}
		return 7.5e6
	})
	if p.count(trialRest) != 1 {
		t.Fatalf("%q", p.log)
	}

	// The same where the line carries only a little less, so that the first look shows nothing.
	p = newTrialPath()
	p.run(2*time.Minute, func(bool, time.Duration) float64 { return 12e6 })
	share := 12e6
	p.run(50*time.Second, func(on bool, _ time.Duration) float64 {
		to := 10.9e6
		if on {
			to = 9.9e6
		}
		share += (to - share) * 0.005 / 2
		return share
	})
	if p.count(trialRest) != 1 {
		t.Fatalf("%q", p.log)
	}
}

// The bound has made way for somebody else's traffic in a deep queue. What comes after it may be shared as well.
func TestTrialLooksSoonAfterADeepQueue(t *testing.T) {
	p := newTrialPath()
	p.run(2*time.Minute, func(bool, time.Duration) float64 { return 12e6 })
	for range 200 {
		p.now = p.now.Add(5 * time.Millisecond)
		p.g.Report(p.now, lane.Progress{Sent: 60_000, Delivered: 60_000, RTT: 85 * time.Millisecond, MinRTT: 15 * time.Millisecond})
	}
	if s := p.g.Stats(); s.GaveWay != 1 || s.Bound > 0 {
		t.Fatalf("%+v", s)
	}
	p.run(deepFor+(trialFirst+trialWatch+4)*time.Second, func(on bool, _ time.Duration) float64 {
		if on {
			return 7.0e6
		}
		return 7.5e6
	})
	if p.count(trialRest) != 1 {
		t.Fatalf("%q", p.log)
	}
}

// Nor do the seconds before a lull, whether a little traffic went on in it or none: the next download is tried from
// the start.
func TestTrialForgetsAllAfterALull(t *testing.T) {
	for _, c := range []struct{ before, call, free, bound float64 }{
		{7e6, 250e3, 10.6e6, 7.8e6},
		{12e6, 0, 10.6e6, 9.6e6},
	} {
		p := newTrialPath()
		p.run(105*time.Second, func(bool, time.Duration) float64 { return c.before })
		if c.call > 0 {
			p.run(10*time.Minute, func(bool, time.Duration) float64 { return c.call })
		} else {
			p.now = p.now.Add(10 * time.Minute)
		}
		held, longest := 0, 0
		for range 150 {
			p.run(time.Second, shareLost(c.free, c.bound))
			if held++; p.g.Stats().Bound == 0 {
				held = 0
			}
			longest = max(longest, held)
		}
		if longest > trialFirst+trialWatch {
			t.Errorf("%+v: held for %d s in a row: %q", c, longest, p.log)
		}
	}
}

// A session that comes in pieces too short to compare is let go all the same: a video, or one file after the other.
// Between them the lanes run dry.
func TestTrialLetsGoOfASessionThatComesInPieces(t *testing.T) {
	for _, c := range []struct{ piece, gap time.Duration }{
		{3500 * time.Millisecond, 500 * time.Millisecond},
		{600 * time.Millisecond, 3400 * time.Millisecond},
		{500 * time.Millisecond, 150 * time.Millisecond},
	} {
		p := newTrialPath()
		p.run((trialWatch+3)*time.Second, func(bool, time.Duration) float64 { return 10.6e6 })
		if p.g.Stats().Bound == 0 {
			t.Fatal("no bound")
		}
		pieces, held := int(2*time.Minute/c.piece), 0
		for range pieces {
			p.g.Report(p.now, lane.Progress{Outstanding: -1 << 20})
			p.now = p.now.Add(c.gap)
			p.g.Report(p.now, lane.Progress{Outstanding: 1 << 20})
			p.run(c.piece, func(on bool, _ time.Duration) float64 {
				if on {
					return 7.8e6
				}
				return 10.6e6
			})
			if p.g.Stats().Bound > 0 {
				held++
			}
		}
		if held > pieces/4 {
			t.Errorf("%+v: held in %d of %d pieces: %q", c, held, pieces, p.log)
		}
	}
}

// So a download after a call isn't held to what the call needed.
func TestTrialForgetsTheBoundAfterALittleTraffic(t *testing.T) {
	p := newTrialPath()
	p.run((trialWatch+3)*time.Second, func(bool, time.Duration) float64 { return 12e6 })
	if p.g.Stats().Bound == 0 {
		t.Fatal("no bound")
	}
	p.run((boundMemory+2)*time.Second, func(bool, time.Duration) float64 { return 100e3 })
	if p.run(200*time.Millisecond, func(bool, time.Duration) float64 { return 6e6 }); p.g.Stats().Bound > 0 {
		t.Fatalf("held to %d bytes in a download that has just begun", p.g.Stats().Bound)
	}
}
