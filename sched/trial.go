package sched

import "time"

// A trial finds out whether the bound costs the session part of the line, by letting go of it now and then.
//
// A deepQueue knows somebody else's download by its queue. In a queue that is no longer than what the bound
// leaves room for, the round trip is the same with that download as without. The session still gives way there,
// more slowly, and it doesn't show: what it gets has become the measure of what the path carries. An opening
// shows little of it either. A session that is let go takes some ten seconds to win back its share.
//
// So the bound waits until the session has stopped growing, however long that takes, and what it got by then is
// what it has to get with the bound. If it gets clearly less, the bound lets go until the session has stopped
// growing again. If that is clearly more than it got with the bound, the bound stands down. If it isn't, the path
// itself carries less than before. A small loss doesn't show that way, so the bound also lets go when it has been
// on for a while, soon at first and more seldom each time that finds nothing.
//
// A line that carries less for a moment looks the same, once. But what the bound costs, it costs each time it
// comes on, and soon. So a loss that comes later only has the bound come on anew.
//
// A mistake costs little, whichever way: without the bound a session is as fast as it was before there was one.
type trial struct {
	on    bool                // the bound is on
	up    time.Duration       // how long it has been, or been gone, while the session was busy
	n     int                 // the whole seconds of that
	secs  [trialWatch]float64 // what the session got in each of the last ones
	row   int                 // how many of those came one after the other, without a quiet spell
	every int                 // the bound lets go after so many, whatever it got
	free  float64             // what it got before the bound came on
	held  float64             // what it got before the bound let go for a trial; zero if it is none
	soon  bool                // that was no more than trialFirst seconds after it had come on

	// The second being measured, and when the session was last busy.
	got  float64
	span time.Duration
	busy time.Time
}

const (
	// The session has stopped growing once the second half of the last trialWatch seconds brought no more than
	// trialGrows times the first, or in a trial trialStill times. A rate that varies by itself passes that sooner
	// or later.
	trialWatch = 6
	trialGrows = 1.05
	trialStill = 1.01
	// The bound lets go when the last trialSure seconds brought less than trialLess of what the session got
	// before, and in any case after trialFirst seconds, then twice as many, up to trialLast. If the session has
	// then grown by more than trialGrows, the bound stands down if it had been on for no more than trialFirst
	// seconds. If it had been on for longer, it comes on anew and lets go again after trialFirst.
	trialSure  = trialWatch / 2
	trialLess  = 0.9
	trialFirst = 10
	trialLast  = 80
	// A session that gets trialMore times what it got before has more to do than it had then, or a better path.
	// Two seconds show that, and it all begins again.
	trialMore = 1.25
	// What came before a quiet spell of trialQuiet isn't measured together with what comes after it, and the
	// second after it doesn't count: the TCP inside begins slowly.
	trialQuiet = 300 * time.Millisecond
)

// stretch takes what a stretch that ends now delivered, in which the session was busy.
func (t *trial) stretch(now time.Time, delivered float64, span time.Duration) {
	if !t.busy.IsZero() && now.Sub(t.busy)-span > boundMemory*time.Second {
		// It has been too long since the last download: the trial begins again.
		t.turn(false)
		t.every = 0
	}
	t.add(now, delivered, span)
}

// add counts a stretch to the second it falls into.
func (t *trial) add(now time.Time, delivered float64, span time.Duration) {
	if !t.busy.IsZero() && now.Sub(t.busy)-span > trialQuiet {
		t.row = -1
	}
	t.got, t.span, t.busy = t.got+delivered, t.span+span, now
	t.up += span
	t.n = int(t.up / time.Second)
	if t.span < time.Second {
		return
	}
	if t.row++; t.row > 0 {
		t.secs[t.row%trialWatch] = t.got / t.span.Seconds()
	}
	t.got, t.span = 0, 0
}

// pause is for a stretch in which the session wasn't busy, or the path stopped: the second it fell into doesn't
// count.
func (t *trial) pause() { t.got, t.span = 0, 0 }

// turn notes that the bound has come on, or gone.
func (t *trial) turn(on bool) {
	t.on, t.up, t.n, t.row, t.held, t.got, t.span = on, 0, 0, 0, 0, 0, 0
}

// last returns what the session got on average in the last n seconds, leaving out the last skip.
func (t *trial) last(n, skip int) float64 {
	var sum float64
	for i := range n {
		sum += t.secs[(t.row-skip-i)%trialWatch]
	}
	return sum / float64(n)
}

// steady reports whether the session has stopped growing since the bound went. If it went for a trial, a share that
// comes back slowly must not pass for none: then the session may hardly grow any more, or has had twice as long.
func (t *trial) steady() bool {
	return t.row >= trialWatch && !t.grows(trialGrows) &&
		(t.held == 0 || !t.grows(trialStill) || t.row >= 2*trialWatch)
}

// grows reports whether the second half of the last trialWatch seconds brought more than by times the first.
func (t *trial) grows(by float64) bool {
	const half = trialWatch / 2
	return t.last(half, 0) > by*t.last(half, half)
}

// outgrown reports whether what the session got before the bound came on says nothing any more.
func (t *trial) outgrown() bool { return t.row >= 2 && t.last(2, 0) > trialMore*t.free }

// due reports whether it is time to let go of the bound. A session that comes in short pieces, as files or a video
// do, never brings trialSure seconds in a row. Then it lets go a little later, without knowing what the session got.
func (t *trial) due() bool {
	return t.n >= t.every+trialWatch || t.row >= trialSure && (t.n >= t.every || t.last(trialSure, 0) < trialLess*t.free)
}
