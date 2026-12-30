package sched

import (
	"math/rand/v2"
	"testing"
	"time"
)

// A windowLine plays a line to a windowTrial, look by look.
type windowLine struct {
	w      windowTrial
	now    time.Time
	got    float64 // what the session gets now, in bytes a second
	tries  int
	opened time.Duration // how long the windows were open
	lanes  time.Duration // how long new lanes take
	waits  time.Duration // how long the ones asked for still take
}

const lineRate = 12.5e6 // 100 Mbit/s

func newWindowLine() *windowLine {
	l := &windowLine{now: time.Unix(1e9, 0), lanes: 200 * time.Millisecond}
	l.w.line, l.w.rng = lineRate, rand.New(rand.NewPCG(1, 2))
	l.w.anew()
	return l
}

// run plays a download that comes to get the part fitted of the line, or open. The session takes a few seconds to
// get there.
func (l *windowLine) run(d time.Duration, fitted, open float64) {
	for range d / windowRetry {
		to := fitted
		if !l.w.on && l.waits <= 0 {
			to = open
		}
		l.got += (to*lineRate - l.got) / 20
		l.look(true)
	}
}

func (l *windowLine) look(busy bool) (did windowStep) {
	l.now, l.waits = l.now.Add(windowRetry), l.waits-windowRetry
	did, _, _ = l.w.step(l.now, l.got*windowRetry.Seconds(), windowRetry, busy, false, l.waits > 0)
	if did == windowsOpen {
		l.tries++
		l.waits = l.lanes
	}
	if !l.w.on {
		l.opened += windowRetry
	}
	return did
}

func (l *windowLine) idle(d time.Duration) {
	l.got = 0
	for range d / windowRetry {
		l.look(false)
	}
}

// want checks how many tries there have been, and for how long the windows were open, and begins to count anew.
func (l *windowLine) want(t *testing.T, tries int, least, most time.Duration) {
	t.Helper()
	if l.tries != tries || l.opened < least || l.opened > most {
		t.Fatalf("%d tries, windows open for %v, want %d and %v to %v", l.tries, l.opened, tries, least, most)
	}
	l.tries, l.opened = 0, 0
}

func TestWindowsOpenBesideADownload(t *testing.T) {
	l := newWindowLine()
	l.run(20*time.Second, 0.5, 0.75)
	l.want(t, 1, 5*time.Second, 12*time.Second)
	// They stay open for windowHolds, and then it takes one more try to open them for twice as long.
	l.run(windowHolds, 0.5, 0.75)
	l.run(windowHolds, 0.5, 0.75)
	l.want(t, 1, 2*windowHolds-20*time.Second, 2*windowHolds)
	// Once the other download is over, they are fitted at the end of that.
	l.run(2*windowHolds, 0.95, 0.9)
	l.want(t, 0, windowHolds/2, 2*windowHolds)
	l.run(10*windowHolds, 0.95, 0.9)
	l.want(t, 0, 0, 0)
}

// A session that has the line to itself is as fast as the line, one that has little to download isn't.
func TestWindowsStayWhereThereIsNothingToGain(t *testing.T) {
	for _, part := range []float64{1, 0.85, 0.05} {
		l := newWindowLine()
		l.run(5*time.Minute, part, part)
		l.want(t, 0, 0, 0)
	}
}

// What a session gets on a line that carries less than it is said to, or from a slow server, isn't for its windows
// to change. Each try costs new lanes, so there are few.
func TestWindowsAreSeldomTriedInVain(t *testing.T) {
	l := newWindowLine()
	l.run(time.Hour, 0.7, 0.7)
	if l.tries < 12 || l.tries > 20 || l.opened > 20*10*time.Second {
		t.Fatalf("%d tries in an hour, windows open for %v", l.tries, l.opened)
	}
	l.tries = 0
	// After a long while it is worth looking again soon.
	l.idle(time.Hour)
	l.opened = 0 // the last try may still have been under way
	l.run(windowHolds+time.Minute, 0.7, 0.7)
	l.want(t, 2, 0, 2*20*time.Second)
}

// A download that is still growing gets less than the line for that reason.
func TestWindowsWaitForADownloadToGrow(t *testing.T) {
	l := newWindowLine()
	for l.got < 0.9*lineRate {
		l.got += 0.004 * lineRate // a tenth of the line in 2.5 s
		if l.look(true) != windowsStay {
			t.Fatalf("a try at %.0f%% of the line", 100*l.got/lineRate)
		}
	}
}

// Files that take a few seconds each show nothing, however many there are, and are no reason for new lanes.
func TestWindowsAreNotTriedOnShortDownloads(t *testing.T) {
	l := newWindowLine()
	for range 100 {
		l.run(5*time.Second, 0.5, 0.75)
		l.idle(5 * time.Second)
	}
	l.want(t, 0, 0, 0)
}

// try runs until a try begins.
func (l *windowLine) try() {
	for l.w.on {
		l.run(windowRetry, 0.5, 0.75)
	}
}

// A download that ends during a try leaves it without an answer: the next one may come from a faster server. The next
// try is some time off then.
func TestWindowsAreFittedAgainWhenTheDownloadEnds(t *testing.T) {
	l := newWindowLine()
	l.try()
	l.idle((boundMemory - 1) * time.Second)
	if l.w.on {
		t.Fatal("a pause ended the try")
	}
	l.idle(2 * time.Second)
	l.want(t, 1, boundMemory*time.Second, (boundMemory+1)*time.Second)
	l.run(time.Minute, 0.5, 0.75)
	l.want(t, 0, 0, 0)
	l.run(150*time.Second, 0.5, 0.75)
	l.want(t, 1, 30*time.Second, 150*time.Second)
}

// One that goes on in short pieces never gives an answer.
func TestATryOfWindowsEnds(t *testing.T) {
	l := newWindowLine()
	l.try()
	for range 7 {
		l.run(5*time.Second, 0.5, 0.75)
		l.idle(2 * time.Second)
	}
	l.want(t, 1, windowTry, windowTry+time.Second)
}

// The other download may begin in the middle of the session's own. What that got before is no measure for the try.
func TestWindowsOpenWhenADownloadJoins(t *testing.T) {
	l := newWindowLine()
	l.run(time.Minute, 0.95, 0.9)
	l.want(t, 0, 0, 0)
	l.run(time.Minute, 0.5, 0.7)
	l.want(t, 1, 40*time.Second, time.Minute)
	if !l.w.costs {
		t.Fatal("the try showed nothing")
	}
}

// What the session gets falls for a while beside another download. The last of it is the measure, or the try looks as if
// it had brought nothing.
func TestWindowsAreTriedAgainstTheLastSeconds(t *testing.T) {
	l := newWindowLine()
	l.got = 0.75 * lineRate
	for l.w.on {
		l.got -= 0.0025 * lineRate // from three quarters of the line to under six tenths in 7 s
		l.look(true)
	}
	l.run(20*time.Second, 0.6, 0.66)
	l.want(t, 1, 15*time.Second, 21*time.Second)
}

// What the session gets before its new lanes are there says nothing about them.
func TestWindowsWaitForNewLanes(t *testing.T) {
	l := newWindowLine()
	l.lanes = 15 * time.Second
	l.run(time.Minute, 0.5, 0.75)
	l.want(t, 1, 45*time.Second, time.Minute)
	if !l.w.costs {
		t.Fatal("the try ended without them")
	}
}

// Tries that came at the same intervals each time would mark a client.
func TestWindowsAreTriedAtIrregularTimes(t *testing.T) {
	l := newWindowLine()
	seen := map[time.Duration]bool{}
	for range 10 {
		l.w.show(l.now, true)
		d := l.w.until.Sub(l.now)
		if d < windowHolds*3/4 || d > windowHoldsMax*5/4 {
			t.Fatalf("a verdict holds for %v", d)
		}
		seen[d.Round(time.Second)] = true
		l.now = l.w.until
	}
	if len(seen) < 8 {
		t.Fatalf("ten verdicts hold for only %d different times", len(seen))
	}
}

// On another network everything begins anew.
func TestWindowsForgetOnAnotherNetwork(t *testing.T) {
	l := newWindowLine()
	l.run(time.Minute, 0.5, 0.75)
	l.w.anew()
	if !l.w.on || l.w.line != lineRate || !l.w.until.IsZero() {
		t.Fatalf("still knows %+v", l.w)
	}
}
