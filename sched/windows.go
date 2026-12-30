package sched

import (
	"math/rand/v2"
	"time"
)

// A windowTrial finds out whether fitted windows (Pool.fitWindows) cost a session part of its line, and says when
// the lanes are to offer all they can instead.
//
// Fitted windows keep the node's connections out of the queue on the line. They also end BBR's first phase, in which
// it sends nearly three times what it has measured. The lanes of a download through the tunnel mostly stay in that
// phase (see Limiter), and that is what gives a session its place beside somebody else's download. In the lab, on a
// line of 100 Mbit/s with a queue of 60 ms, fitted windows took it from 63 Mbit/s to 45.
//
// Opening the windows later doesn't bring that back. A connection doesn't return to its first phase, and out of it
// wins little and may lose more. So the lanes are replaced as well.
//
// The round trip shows somebody else's download only where the queue is long, and there a session alone on a line
// that carries less than it is said to looks the same. So the rate decides. A client that fits windows knows what
// its line carries, and the session has nothing to gain while it gets most of that. If it gets less and isn't
// growing, the windows open for a try. If that brings more, once the old lanes are gone, they stay open. If it
// doesn't, the windows are fitted again. Either way it is some time until the next try, since new lanes aren't free,
// and a client that opened them all the time would stand out.
type windowTrial struct {
	trial               // on is whether the windows are fitted
	line  float64       // what the line carries, in bytes a second
	rng   *rand.Rand    // draws how long a verdict holds
	began time.Time     // when the try began that is under way
	until time.Time     // what the last one showed holds until then
	holds time.Duration // that was about so long
	costs bool          // it showed that the windows cost something
}

const (
	// A session that gets windowEnough of what its line carries is as good as alone on it: tunnels on a home line
	// got nine tenths. One that gets less than windowLeast is a call or a stream, and has nothing to gain, unless
	// the queue is so long that fitted windows allow no more.
	windowEnough = 0.8
	windowLeast  = 0.1
	// What a try shows holds for about windowHolds, and twice as long each time the next one comes soon after and
	// shows the same, up to windowHoldsMax. One that has shown nothing after windowTry, or when the download is
	// over, never will.
	windowHolds    = 2 * time.Minute
	windowHoldsMax = 4 * time.Minute
	windowTry      = 40 * time.Second
	// windowOverlap is how long a lane goes on that a try has replaced, once the new one has had its first moments:
	// until it is quiet, but no longer than this (compare Churn.MaxOverlap). The new ones grow fast, and the old ones
	// aren't to count for what they get.
	windowOverlap = 4 * time.Second
)

// What a look has windowTrial do.
type windowStep int

const (
	windowsStay windowStep = iota
	windowsOpen            // they open for a try, and the session is to get new lanes
	windowsCost            // the session gets more like this: they stay open
	windowsFit             // they are fitted again
)

func (s windowStep) String() string {
	return [...]string{"stay", "open for a try", "cost the session its share", "are fitted again"}[s]
}

// anew forgets what a try has shown, as on another network.
func (w *windowTrial) anew() {
	*w = windowTrial{line: w.line, rng: w.rng}
	w.turn(true)
}

// turn notes that the windows are fitted from here, or open.
func (w *windowTrial) turn(on bool) {
	w.trial.turn(on)
	w.row = -1 // the second in which that happens doesn't count
}

// show notes what a try has shown.
func (w *windowTrial) show(now time.Time, costs bool) {
	if costs == w.costs && w.holds > 0 && now.Sub(w.until) < w.holds {
		w.holds = min(2*w.holds, windowHoldsMax)
	} else {
		w.holds = windowHolds
	}
	w.costs, w.until = costs, now.Add(time.Duration((0.75+0.5*w.rng.Float64())*float64(w.holds)))
	w.turn(!costs)
}

// step looks at what the session was delivered since the last look, span ago, and decides whether the windows are
// fitted from here (w.on). It was busy or it wasn't. deep is whether the queue was long with fitted windows, and
// waits whether lanes that a try replaces are still there. held and free are what the session got with fitted
// windows and without, where that has been measured.
func (w *windowTrial) step(now time.Time, got float64, span time.Duration, busy, deep, waits bool) (did windowStep, held, free float64) {
	held = w.held
	switch {
	case held > 0 && (now.Sub(w.began) > windowTry || now.Sub(w.busy) > boundMemory*time.Second):
		w.show(now, false)
		return windowsFit, held, 0
	case held == 0 && !w.on && !now.Before(w.until):
		w.turn(true)
		did = windowsFit
	}
	if !busy {
		w.pause()
		return did, held, 0
	}
	w.add(now, got, span)
	switch {
	case w.on:
		if w.row < trialWatch || now.Before(w.until) || w.grows(trialGrows) {
			break
		}
		// If another download has just begun, what the session got before that is no measure for the try.
		held = w.last(trialSure, 0)
		if held < windowLeast*w.line && !deep || max(held, w.last(trialSure, trialSure)) >= windowEnough*w.line {
			break
		}
		w.turn(false)
		w.held, w.began = held, now
		return windowsOpen, held, 0
	case held == 0:
	case waits:
		w.row = -1
	case w.steady():
		free = w.last(trialWatch, 0)
		if w.show(now, free > trialGrows*held); w.on {
			return windowsFit, held, free
		}
		return windowsCost, held, free
	}
	return did, 0, 0
}
