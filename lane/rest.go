package lane

import (
	"sync"
	"time"
)

// BBR rests on the least round trip it has seen. When that reading is ten seconds old, the next
// acknowledgement has it cut the connection to four packets a round trip for 200 ms, to drain the queue
// and take another. In a tunnel this stops more than the one lane: what the lane had been given waits in
// the kernel, the receiver holds everything behind it to keep the order, and the TCP connections inside
// run out of acknowledgements. Under a download the whole tunnel stood still for a quarter of a second
// every ten seconds.
//
// The kernel leaves the cut out for a connection that has just started again from nothing in flight: it
// has drained its queue by itself, so BBR takes the reading from its first acknowledgement and goes on
// (bbr_update_min_rtt and idle_restart in tcp_bbr.c, the same from Linux 5.15 to 6.12). So a busy lane
// rests. It stops writing in time for its last acknowledgement to come back before the reading expires,
// and starts again so that the first one comes back after. That takes the queue on the path and
// restMargin and restAfter, 20 to 40 ms on a short path and about a round trip on a long one, in place of
// a round trip and 200 ms, and the scheduler, which is told, has the other lanes carry on meanwhile. BBR
// has its reading either way.
const (
	// bbrWindow is how long BBR goes by one reading (bbr_min_rtt_win_sec).
	bbrWindow = 10 * time.Second
	// restMargin is how long before the reading expires the last acknowledgement is meant to be back,
	// and restAfter how long after it the first may be: the kernel counts in ticks of up to 10 ms, and
	// the lane learns of a new reading up to sockMaxAge after it was taken.
	restMargin = 4 * time.Millisecond
	restAfter  = 12 * time.Millisecond
	// restLate is how long after the reading expires a rest stops waiting for a connection that has not
	// drained: the next acknowledgement brings the cut whatever the lane does.
	restLate = 8 * time.Millisecond
	// restLead is how long before it is due a rest is settled.
	restLead = 4 * time.Millisecond
	// restDoubt is the most a reading's age may be in doubt. A rest covers all of the doubt, and is that
	// much longer unless the round trip is longer still. A lane that is not writing looks every
	// monitorInterval, and one that is idle does not look at all.
	restDoubt = monitorInterval + 20*time.Millisecond
	// restMost is the longest a rest may be, besides two round trips: about what the cut costs. A round
	// trip that has shot up asks for more.
	restMost = 100 * time.Millisecond
	// restBusy is how much a lane must have in flight for a rest to be worth it: a connection sending
	// less than this hardly notices four packets a round trip.
	restBusy = 32 << 10
	// A lane starts again with restStart bytes at least, or after restStartWait, and in one record. The
	// kernel takes no reading from the acknowledgement of a lone small packet, which the peer may have
	// delayed, and the next one would bring the cut. A lane that has not started after restIdle has
	// nothing to send, and its next record is like any other.
	restStart     = 3 * 1448
	restStartWait = 6 * time.Millisecond
	restIdle      = 100 * time.Millisecond
	// After restMisses rests in a row that did not spare the lane the cut, it takes none for restSkip:
	// the path loses too much for the connection to drain in time, or the system's BBR works some other
	// way.
	restMisses = 3
	restSkip   = 2 * time.Minute
)

// bbrInfo is what the kernel says about a connection that runs BBR.
type bbrInfo struct {
	minRTT  time.Duration
	probing bool // cut to four packets, to take a reading
}

// rest is a time for a lane to keep still. It stops writing at stop and starts again at start, or once the
// connection has drained, and at limit in any case.
type rest struct{ stop, start, limit time.Time }

// rester works out when a lane should rest. It is told of every look at the connection.
type rester struct {
	mu      sync.Mutex
	last    bbrInfo
	seen    time.Time // when the last look began; zero before the first
	from    time.Time // the reading was taken between from and to
	to      time.Time
	pending bool // a rest is settled or over, and it is not known yet whether it worked
	over    bool // the pending rest is over
	misses  int
	skip    time.Time // no rests before this
	rests   uint64    // rests taken
	cuts    uint64    // cuts seen
}

// note takes a look at the connection that began at began and was over at ended.
func (r *rester) note(b bbrInfo, began, ended time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if began.Before(r.seen) {
		return // looks are taken on several goroutines and can arrive out of turn
	}
	// BBR stamps a reading when it takes one, which is when the figure changes, and again when a cut ends.
	taken := b.minRTT != r.last.minRTT
	if taken || b.probing || r.last.probing {
		r.from, r.to = r.seen, ended
	}
	if entered := b.probing && !r.last.probing; entered {
		r.cuts++
		if r.pending {
			r.pending = false
			if r.misses++; r.misses >= restMisses {
				r.misses, r.skip = 0, ended.Add(restSkip)
			}
		}
	} else if taken && r.pending && r.over {
		r.pending, r.misses = false, 0
	}
	r.last, r.seen = b, began
}

// plan returns the rest the lane should take before the reading expires, if it should take one at all. rtt
// is its round trip now, queue included, and unsent how long the kernel needs to send what it already
// holds.
func (r *rester) plan(rtt, unsent time.Duration) (rest, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.from.IsZero() || r.to.Sub(r.from) > restDoubt || r.last.probing {
		return rest{}, false
	}
	// The round trip is a smoothed one, and the last packets may see a longer queue.
	drain := rtt + rtt/8 + unsent
	p := rest{
		stop:  r.from.Add(bbrWindow - restMargin - drain),
		start: r.to.Add(bbrWindow + restAfter - r.last.minRTT),
		limit: r.to.Add(bbrWindow + restLate),
	}
	// On a long path the connection takes longer than that to drain, and it has to.
	if drained := p.stop.Add(drain); p.start.Before(drained) {
		p.start = drained
	}
	if p.limit.Before(p.start) {
		p.limit = p.start
	}
	return p, !p.stop.Before(r.skip) && p.start.Sub(p.stop) <= 2*r.last.minRTT+restMost
}

// begin notes that a rest is settled, and end that it is over.
func (r *rester) begin() {
	r.mu.Lock()
	r.pending, r.over = true, false
	r.mu.Unlock()
}

func (r *rester) end() {
	r.mu.Lock()
	r.over = true
	r.rests++
	r.mu.Unlock()
}

// cut reports whether the connection was cut at the last look.
func (r *rester) cut() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.last.probing
}

func (r *rester) counts() (rests, cuts uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.rests, r.cuts
}

// noteBBR takes a look at what BBR says, as part of a look at the connection that began at now.
func (l *Lane) noteBBR(now time.Time) {
	if l.rester == nil || l.rc == nil {
		return
	}
	if b, ok := readBBR(l.rc); ok {
		l.rester.note(b, now, time.Now())
	}
	var at time.Duration
	if p, ok := l.restPlan(); ok {
		at = p.stop.Sub(l.created)
	}
	l.restAt.Store(int64(at))
}

// restPlan is the lane's plan as of what the kernel last said.
func (l *Lane) restPlan() (rest, bool) {
	s := l.sock.Load()
	if s == nil || s.inflight < restBusy {
		return rest{}, false
	}
	var unsent time.Duration
	if rate := s.sendRate(); rate > 0 {
		unsent = time.Duration(s.notsent / rate * float64(time.Second))
	}
	return l.rester.plan(s.rtt, unsent)
}

// settle returns the lane's rest from restLead before it is due until it is over, and nil at other times.
// Once settled it no longer goes by what the connection says, which changes as the scheduler turns to other
// lanes and this one drains. The scheduler settles it as well as the writer, which sleeps when it has
// nothing to write.
func (l *Lane) settle(now time.Time) *rest {
	if r := l.resting.Load(); r != nil {
		return r
	}
	if at := l.restAt.Load(); at == 0 || now.Sub(l.created) < time.Duration(at)-restLead {
		return nil
	}
	p, ok := l.restPlan()
	// Too late, the last acknowledgement would come after the reading has expired.
	if early := p.stop.Sub(now); !ok || early > restLead || -early > l.RTT()/8+restMargin/2 {
		return nil
	}
	if !l.resting.CompareAndSwap(nil, &p) {
		return l.resting.Load()
	}
	l.rester.begin()
	return &p
}

// restDelay is how much longer a packet given to the lane now takes because of a rest, for ETA. wait is how
// long the lane needs for what is queued ahead of it: a packet still queued when the rest begins stays for
// all of it.
func (l *Lane) restDelay(now time.Time, wait time.Duration) time.Duration {
	if l.rester == nil {
		return 0
	}
	r := l.settle(now)
	if r == nil {
		if at := l.restAt.Load(); at == 0 || now.Sub(l.created)+wait < time.Duration(at)-restLead {
			return 0
		}
		p, ok := l.restPlan()
		if !ok || now.After(p.stop) {
			return 0
		}
		r = &p
	}
	switch {
	case !now.Before(r.start):
		if s := l.sock.Load(); s != nil && (s.inflight > 0 || s.notsent > 0) {
			return max(r.limit.Sub(now), 0)
		}
		return 0
	case now.After(r.stop):
		return r.start.Sub(now)
	case now.Add(wait).Before(r.stop.Add(-restLead)):
		return 0
	}
	return r.start.Sub(r.stop)
}

// rest is asked by the writer before every record, and says how long it must keep still first: 0 unless
// the lane is resting. The caller holds mu.
func (l *Lane) rest(now time.Time) time.Duration {
	if l.rester == nil {
		return 0
	}
	r := l.settle(now)
	if r == nil || now.Before(r.stop) {
		return 0
	}
	s := l.readSock(now)
	if s == nil {
		s = l.sock.Load()
	}
	left := r.start.Sub(now)
	switch {
	case l.rester.cut():
		// BBR is taking its reading, and there is nothing left to rest for.
	case left > 0:
		return left
	case (s.inflight > 0 || s.notsent > 0) && now.Before(r.limit):
		return sockMaxAge
	case l.queued < restStart && -left < restStartWait:
		return sockMaxAge
	}
	for i, at := range l.dataAt {
		l.dataAt[i] += int64(r.still(at, now))
	}
	l.fresh = -left < restIdle
	l.resting.Store(nil)
	l.rester.end()
	return 0
}

// still is how long the lane has kept still since at, in unix ns, when a packet was queued. That time says
// nothing about how fast the queue moves, and does not count against its limit (see Send).
func (r *rest) still(at int64, now time.Time) time.Duration {
	return max(min(now.Sub(r.stop), time.Duration(now.UnixNano()-at)), 0)
}
