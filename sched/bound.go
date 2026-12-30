package sched

import (
	"sync/atomic"
	"time"

	"github.com/pangeavpn/tectonic/lane"
)

// A bound holds down how much a session has on its way, over all its lanes: what its path carries in a
// round trip, and a short queue.
//
// BBR sends each connection up to twice what it takes the path to hold, and a session has two of them or
// more on one path. Where the queue there is short, as a cable line's is, they overflow it several times a
// second, both at once, and the receiver holds everything behind each loss until it has been sent again. A
// client that knows its line's rate prevents that with the windows it offers (PoolConfig.ReceiveRate), but
// most can't know it, and a line that carries less in the evening makes the figure too high.
//
// So the node goes by the most the session has delivered lately. That can go wrong in one way: the bound
// decides what is delivered, so a bound that is too low lowers itself. Four things prevent it. It leaves room for
// more than the path was seen to hold. It opens for a moment every few seconds: if more comes through then, its
// margin was too small and grows. It stands down where a larger margin doesn't help either. And it is on trial
// (see trial): it lets go now and then, and stands down if the session gets more without it.
//
// The last is above all for somebody else's download on the same line. A bounded session gives way to that,
// delivers less, and the bound follows it down. Where the queue is deep the round trip shows it at once, and the
// bound makes way (see deepQueue). The openings don't prevent it: they show more, since a larger part of the
// queue is a larger part of the line, and the margin grows, but more slowly than the other download.
//
// The margin has to cover more than the queue. Acknowledgements on cable, Wi-Fi and mobile links come in
// batches, and what waits for one counts as on its way. A batch shows as more delivered at once than the
// path carries in that time, as BBR measures it (extra_acked), and the margin is at least as long as the path
// takes for the largest batch of a stretch, on average: a link that stops for a moment now and then hardly
// moves that.
//
// Lanes may end in different places, as a CDN's edge and the client do, so the round trip of each counts
// for what it delivers. It is the least the lane has ever seen, not the least of late, which would have the
// session's own queue in it. Where a route has become longer since, the margin makes up for it. A lane that
// joined a download may never have seen the path without that queue, so a round trip that is longer than
// another lane's by no more than the margin is taken to be the same.
//
// Loss doesn't move the bound. A path that loses packets at random carries as much as before.
const (
	// boundMargin is how long a queue the bound leaves room for at first, and boundMarginMax the most
	// that grows to. On a long path the room is half a round trip, if that is more.
	boundMargin    = limitQueue
	boundMarginMax = 100 * time.Millisecond
	// The bound is never lower than boundLeast, in bytes, nor than boundLane for each lane. Lines under some
	// 40 Mbit/s hold less, queue and all, and are left to BBR. A lane's kernel holds some 40 KB it has not
	// sent yet, which is most of what a slow lane holds, and a network that caps each connection has the
	// client open many of those.
	boundLeast = 256 << 10
	boundLane  = 96 << 10
	// The rate is measured over stretches of boundSpan, or a round trip where that is longer, and the
	// highest of the last boundMemory seconds counts.
	boundSpan   = 100 * time.Millisecond
	boundMemory = 10
	// Once it has held the session back for boundSure stretches, the bound opens to boundOpen times itself
	// for boundOpenFor, or four round trips. If boundMore times as much comes through as on average in
	// those stretches, twice in a row, the margin grows by boundWiden: once is often chance, since what a
	// line delivers in a quarter of a second varies by a tenth. If no more than boundSame times as much
	// does, it shrinks by boundNarrow; in between it is about right. Each opening may overflow the queue the
	// bound is there to keep short, so after one that didn't show more the next is twice as far off, from
	// boundOpenEvery to boundOpenMax. That is less than boundMemory, or the rate an opening showed would be
	// forgotten before the next.
	boundSure      = 3
	boundOpenEvery = 2 * time.Second
	boundOpenMax   = 8 * time.Second
	boundOpenFor   = 300 * time.Millisecond
	boundOpen      = 1.3
	boundMore      = 1.12
	boundSame      = 1.03
	boundWiden     = 1.5
	boundNarrow    = 0.9
	// boundNap is how long a lane that finds the bound reached waits before it looks again.
	boundNap = time.Millisecond
)

// bound is reported to under the Limiter's lock; full may be called without it.
type bound struct {
	out     atomic.Int64 // what the lanes' connections hold, in bytes
	most    atomic.Int64 // the bound; zero while there is none
	reached atomic.Bool  // it has held something back in this stretch

	secs   [boundMemory]boundSecond
	lanes  int
	margin time.Duration
	room   time.Duration // margin, or what batches ask for if that is more
	least  time.Duration // the shortest lane's least round trip lately

	// The stretch being measured. transit is what was delivered times the round trips it took.
	from                     time.Time
	sent, delivered, transit float64
	// What the stretch before it delivered, and how many seconds it took.
	lastDelivered, lastSpan float64

	// The batch being measured: what has been delivered since batchFrom, for as long as that is more than
	// the path carries in the time, and by how much it has been more at most in this stretch.
	batchFrom      time.Time
	batch, largest float64

	// The rates of the last stretches in which the bound held the session back from start to end.
	recent  [int(time.Second / boundSpan)]float64
	nRecent int
	was     bool // it was reached in the stretch before this one

	rtt   time.Duration // the shortest round trip of a lane that delivers, in this stretch
	queue deepQueue
	trial trial

	opened   time.Time     // when the bound opened; zero while it isn't open
	next     time.Time     // it doesn't open before this
	every    time.Duration // how long after this opening the next one is due
	before   float64       // the average of recent when it opened
	through  float64       // the sum of the rates of the nThrough stretches since
	nThrough int
	more     bool   // more came through at the last opening
	widened  uint64 // how many times the margin has grown

	rest   time.Time // there is no bound before this
	rested int       // how many times in a row it has stood down

	log func(msg string, args ...any) // the Limiter's
}

// boundSecond is the most a second has shown.
type boundSecond struct {
	at     int64
	rate   float64       // bytes delivered a second
	onPath float64       // the bytes that takes on the lanes' paths, without a queue
	rtt    time.Duration // the longest lane's least round trip
	least  time.Duration // the shortest lane's

	batches time.Duration // the sum of its stretches' largest batches
	n       int           // how many stretches that is
}

// full reports whether the session has as much on its way as it may.
func (b *bound) full() bool {
	most := b.most.Load()
	if most == 0 || b.out.Load() < most {
		return false
	}
	b.reached.Store(true)
	return true
}

func (b *bound) report(now time.Time, p lane.Progress) {
	b.lanes += p.Lanes
	if b.out.Add(p.Outstanding) <= p.Outstanding {
		// Nothing was on its way: this starts a new stretch, and the pause was not the path's doing.
		b.from = time.Time{}
	}
	if b.from.IsZero() {
		if b.margin == 0 {
			b.margin, b.room = boundMargin, boundMargin
		}
		b.from, b.sent, b.delivered, b.transit, b.lastDelivered, b.lastSpan = now, 0, 0, 0, 0, 0
		b.batch, b.largest, b.rtt, b.queue.sure, b.was = 0, 0, 0, 0, false
		b.trial.pause()
		b.reached.Store(false)
		b.pause(now)
		return
	}
	at := now.Unix()
	s := &b.secs[at%boundMemory]
	if s.at != at {
		*s = boundSecond{at: at}
	}
	b.sent += float64(p.Sent)
	// A lane left on a dead path goes on sending its losses again, and its round trip was the old path's.
	if p.Delivered > 0 {
		s.least = shorter(s.least, p.MinRTT)
		b.rtt = shorter(b.rtt, p.RTT)
		b.queue.lane(now, p.MinRTT)
		rtt := p.MinRTT
		if least := shorter(b.least, s.least); rtt <= least+b.room {
			rtt = least
		}
		s.rtt = max(s.rtt, rtt)
		b.delivered += float64(p.Delivered)
		b.transit += float64(p.Delivered) * rtt.Seconds()
	}
	most := b.lately(at)
	if p.Delivered > 0 && most.rate > 0 {
		if b.batch <= most.rate*now.Sub(b.batchFrom).Seconds() {
			b.batch, b.batchFrom = 0, now.Add(-p.Since)
		}
		b.batch += float64(p.Delivered)
		b.largest = max(b.largest, b.batch-most.rate*now.Sub(b.batchFrom).Seconds())
	}
	span, due := now.Sub(b.from), max(boundSpan, most.rtt)
	if span < due {
		return
	}
	got, busy := b.delivered/span.Seconds(), b.sent >= limitMinSent
	// What a path delivers after it stopped for a moment makes up for the stretch before, and is not its rate.
	rate := min(got, (b.lastDelivered+b.delivered)/(b.lastSpan+span.Seconds()))
	onPath := 0.0
	if b.delivered > 0 {
		onPath = rate * b.transit / b.delivered
	}
	if busy && span <= 2*due {
		b.trial.stretch(now, b.delivered, span)
	} else {
		b.trial.pause()
	}
	b.lastDelivered, b.lastSpan = b.delivered, span.Seconds()
	b.from, b.sent, b.delivered, b.transit = now, 0, 0, 0
	if busy && most.rate > 0 {
		d := time.Duration(b.largest / most.rate * float64(time.Second))
		s.batches, s.n = s.batches+d, s.n+1
		most.batches, most.n = most.batches+d, most.n+1
	}
	b.batch, b.largest = 0, 0
	if most.rate == 0 {
		b.trial.turn(false) // it has been too long since the last download
		b.trial.every = 0
	}
	s.rate, s.onPath = max(s.rate, rate), max(s.onPath, onPath)
	most.rate, most.onPath = max(most.rate, rate), max(most.onPath, onPath)

	reached := b.reached.Swap(false)
	switch {
	case !busy || span > 2*due:
		b.pause(now)
	case reached && b.was && b.opened.IsZero():
		b.recent[b.nRecent%len(b.recent)] = got
		b.nRecent++
	}
	b.was = reached
	if was := b.queue.deep(now); busy && span <= 2*due && b.queue.stretch(now, b.rtt, max(limitQueue, b.queue.nearest/2)) {
		if !was {
			b.say("bound makes way for a deep queue", "rtt", b.rtt, "nearest", b.queue.nearest, "margin", b.margin, "bytes", b.most.Load())
		}
		b.margin, b.more = boundMargin, false // what the openings showed was somebody else's part of the line
		b.pause(now)
	}
	b.rtt = 0
	open := b.open(now, got, most)
	b.least, b.room = most.least, max(b.margin, most.batch())
	if !b.fits(now, most.onPath == 0 || b.queue.deep(now)) {
		b.most.Store(0)
		return
	}
	hold := max(most.onPath+most.rate*b.room.Seconds(), most.onPath*3/2, boundLeast, float64(b.lanes)*boundLane)
	b.most.Store(int64(open * hold))
}

// fits reports whether there is to be a bound for the next stretch, and has it on trial. not is whether there
// can't be one whatever a trial shows.
func (b *bound) fits(now time.Time, not bool) bool {
	t := &b.trial
	switch {
	case not || now.Before(b.rest):
		if t.on {
			t.every = trialFirst // whoever fills the queue may still be there when the bound comes back
		}
		if t.on || t.held > 0 {
			t.turn(false)
		}
	case t.on && t.outgrown():
		t.turn(false)
		t.every = trialFirst
		b.pause(now)
	case t.on && t.due():
		held := 0.0
		if t.row >= trialSure {
			held = t.last(trialSure, 0)
		}
		b.say("bound lets go for a trial", "held_mbit", held*8/1e6, "free_mbit", t.free*8/1e6, "after", t.n, "margin", b.margin)
		if t.n >= t.every {
			t.every = min(2*t.every, trialLast)
		} else {
			t.every = trialFirst // something was lost, whatever this trial shows
		}
		if t.soon = t.n <= trialFirst; !t.soon && held > 0 {
			b.rested = 0
		}
		t.turn(false)
		t.held = held
		b.pause(now)
	case !t.on && t.steady():
		free, held := t.last(trialWatch/2, 0), t.held
		more := held > 0 && free > trialGrows*held
		if more || t.every == 0 || held > 0 && free < trialLess*t.free {
			t.every = trialFirst // the line has changed, or there is somebody else on it now
		}
		if more && t.soon {
			b.say("bound costs the session its share", "held_mbit", held*8/1e6, "free_mbit", free*8/1e6)
			t.held = 0
			b.stand(now)
			break
		}
		b.say("bound on", "free_mbit", free*8/1e6, "held_mbit", held*8/1e6, "rtt", b.queue.nearest)
		t.turn(true)
		t.free = free
	}
	return t.on
}

// pause is for when the session stopped by itself for a while: an opening that fell into it shows nothing, and
// what came before is no measure for the next.
func (b *bound) pause(now time.Time) {
	b.nRecent = 0
	if !b.opened.IsZero() {
		b.opened, b.next = time.Time{}, now.Add(b.every)
	}
}

// batch returns the margin that batches of acknowledgements ask for.
func (s *boundSecond) batch() time.Duration {
	return s.batches / time.Duration(max(s.n, 1))
}

// lately returns the most of the last boundMemory seconds, and all their batches.
func (b *bound) lately(at int64) (most boundSecond) {
	for _, s := range b.secs {
		if s.at > at-boundMemory {
			most.rate, most.onPath, most.rtt = max(most.rate, s.rate), max(most.onPath, s.onPath), max(most.rtt, s.rtt)
			most.least = shorter(most.least, s.least)
			most.batches, most.n = most.batches+s.batches, most.n+s.n
		}
	}
	return most
}

// shorter returns the shorter of two round trips, where zero is one not known.
func shorter(a, b time.Duration) time.Duration {
	if a == 0 || b == 0 {
		return a + b
	}
	return min(a, b)
}

// open returns how many times its size the bound is to be for the next stretch, and judges the margin by
// got, the rate of the last one.
func (b *bound) open(now time.Time, got float64, most boundSecond) float64 {
	switch {
	case b.opened.IsZero():
		if now.Before(b.next) || b.nRecent < boundSure {
			return 1
		}
		b.opened, b.before, b.through, b.nThrough = now, 0, 0, 0
		n := min(b.nRecent, len(b.recent))
		for _, r := range b.recent[:n] {
			b.before += r / float64(n)
		}
		return boundOpen
	case now.Sub(b.opened) > boundSpan+most.rtt:
		// What more was sent since has had time to arrive.
		b.through += got
		b.nThrough++
	}
	if now.Sub(b.opened) < max(boundOpenFor, 4*most.rtt) || b.nThrough == 0 {
		return boundOpen
	}
	through := b.through / float64(b.nThrough)
	more := through > boundMore*b.before
	switch {
	case more && b.more:
		b.widen(now, max(most.batch(), time.Duration(most.onPath/most.rate/2*float64(time.Second))))
		more = !now.Before(b.rest) // once it has stood down it takes two again
		b.every = boundOpenEvery
	case more:
		b.every = boundOpenEvery
	default:
		if through < boundSame*b.before {
			b.margin = max(time.Duration(float64(b.margin)*boundNarrow), boundMargin)
		}
		b.every = min(max(2*b.every, boundOpenEvery), boundOpenMax)
	}
	b.say("bound opened", "through_mbit", through*8/1e6, "before_mbit", b.before*8/1e6, "margin", b.margin, "batch", most.batch(),
		"rtt", most.least, "longest", most.rtt, "bytes", b.most.Load(), "widened", b.widened, "rested", b.rested)
	b.more, b.opened, b.next = more, time.Time{}, now.Add(b.every)
	b.nRecent, b.was = 0, false
	return 1
}

// widen makes the margin larger, from least if it is less than that. Where it is as large as it gets, the
// bound stands down.
func (b *bound) widen(now time.Time, least time.Duration) {
	room := max(b.margin, least)
	if room >= boundMarginMax {
		b.stand(now)
		return
	}
	b.margin = min(time.Duration(float64(room)*boundWiden), boundMarginMax)
	b.widened++
}

// stand has the bound stand down on a path it doesn't fit, for as long as the send limit does, longer each time.
func (b *bound) stand(now time.Time) {
	b.rest = now.Add(min(limitRest<<min(b.rested, 10), limitRestMax))
	b.rested++
	b.nRecent, b.more = 0, false
	b.say("bound stands down", "for", b.rest.Sub(now), "margin", b.margin)
}

func (b *bound) say(msg string, args ...any) {
	if b.log != nil {
		b.log(msg, args...)
	}
}
