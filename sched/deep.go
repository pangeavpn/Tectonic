package sched

import "time"

// A deepQueue finds out whether the queue on a path is deep: far longer than the one that a limit on what is on
// its way leaves room for (bound on a node, fitWindows on a client that knows its line).
//
// Such a limit is for short queues, which the lanes overflow. One that holds far more than the limit allows is
// not overflowed so easily, and in it the limit does harm if somebody else fills it, with a download of their
// own. The session's share of the line is its share of the queue: one that keeps out of the queue gives up its
// share. The same goes for a round trip that has become longer, as behind an upload that fills a home line. The
// round trip shows all of these, whether the limit is in force or not, so it need not be known who fills the
// queue, and looking costs nothing.
//
// The round trip is measured against the least any lane has seen, and not against those of the lanes there are
// now: lanes that joined beside somebody else's download have only seen the path with its queue.
type deepQueue struct {
	nearest   time.Duration // the least round trip any lane has seen
	nearestAt time.Time     // when a lane last reported it
	sure      time.Duration // how surely the queue is deep
	until     time.Time     // it counts as deep until then
	found     uint64        // how many times it has been found to be deep
}

const (
	// limitQueue is how long a queue a limit leaves room for. The bound leaves half a round trip on a path more
	// than twice as long.
	limitQueue = 20 * time.Millisecond
	// A queue is deep once the round trip is deepBy times what it is with a queue of limitQueue. On an evening's
	// cable line it reaches that now and then, so one stretch is not enough: what the round trip is over adds
	// up, and what it is under counts against that, by deepStep in a stretch at most. At deepSure the queue
	// counts as deep for deepFor, which begins again for as long as it is. On the lines the limits are for, a
	// real one among them, the sum came to a third of that.
	deepBy   = 1.25
	deepStep = 20 * time.Millisecond
	deepSure = 60 * time.Millisecond
	deepFor  = 30 * time.Second
	// nearestFor is how long the least round trip is remembered after the last lane that had seen it, which is
	// as long as the kernel remembers it for a connection.
	nearestFor = 5 * time.Minute
)

// lane takes the least round trip a lane has seen.
func (q *deepQueue) lane(now time.Time, least time.Duration) {
	if least > 0 && (q.nearest == 0 || least <= q.nearest || now.Sub(q.nearestAt) > nearestFor) {
		q.nearest, q.nearestAt = least, now
	}
}

// stretch takes the shortest round trip of the lanes that delivered, in a stretch in which the session was busy,
// and reports whether it has shown the queue to be deep. room is how long a queue the limit leaves room for.
func (q *deepQueue) stretch(now time.Time, rtt, room time.Duration) bool {
	if rtt == 0 || q.nearest == 0 {
		return false
	}
	if q.deep(now) {
		room = max(room, q.nearest) // the session isn't limited, and may fill as much by itself
	}
	over := rtt - time.Duration(deepBy*float64(q.nearest+room))
	if q.sure = max(q.sure+min(max(over, -deepStep), deepStep), 0); q.sure < deepSure {
		return false
	}
	if !q.deep(now) {
		q.found++
	}
	q.sure, q.until = 0, now.Add(deepFor)
	return true
}

// deep reports whether the queue counts as deep.
func (q *deepQueue) deep(now time.Time) bool { return now.Before(q.until) }
