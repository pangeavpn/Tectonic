package sched

import (
	"cmp"
	"encoding/binary"
	"math"
	"slices"
	"sync"
	"time"
)

// Lanes are separate TCP connections, so packets spread across them arrive
// out of order, and a TCP connection inside the tunnel reads a packet that
// turns up several places late as a lost one: it retransmits and slows down
// for a loss that never happened. The receiver therefore merges the lanes
// back into one ordered stream before handing packets on (design §7).
//
// No sequence number is added for this. WireGuard's data header is in the
// clear: message type 4, the receiver's 32-bit key index, then a 64-bit
// counter that rises by one for every packet sent under that key.
//
// The merge rarely has to guess, because every lane is itself an ordered,
// reliable stream. The sender puts packets on a lane in counter order, so a
// lane that has delivered counter c will never deliver anything below c. A
// missing packet is therefore known to be lost, not late, the moment every
// lane has delivered something beyond it, and the packets behind it go on
// at once. The sender also says which packets it dropped or never had (a
// LOST frame, see Scheduler.Send), and nothing waits for those. Any other
// missing packet is still on its way on some lane, and the packets behind
// it wait: a lane that has lost a segment delivers nothing more until TCP
// has sent the segment again, and then delivers all of it.
//
// A timer bounds that wait, and there are two cases. A lane that was
// delivering when the gap appeared and has gone silent has most likely lost
// a segment, and is given time to recover (HoldFor). A lane that was
// already quiet probably holds nothing: it is idle, or new, and the missing
// packet was on a lane that has since died. It is given only long enough
// for a packet that was put on it at that moment to arrive (IdleHoldFor).
// So is a lane that was carrying only small packets: the long wait is there
// for a transfer inside the tunnel, and a game or a call would rather have
// the next packet than wait for the last.

const (
	// HoldBase and HoldMax set how long a packet waits for the ones before
	// it: four of the receiving lane's round trips and HoldBase more, and
	// no longer than HoldMax.
	//
	// A lane is a TCP connection, so the packet that is waited for is not
	// lost. It is behind a segment the connection has to send again, and
	// the wait should outlast that. A fast retransmission takes one to two
	// round trips, and the round trip itself can double while a queue on
	// the path is full. A retransmission after a timeout takes the round
	// trip and at least 200 ms more. Giving up sooner hands the packets
	// behind the gap on while the gap is still on its way, and a TCP
	// connection inside the tunnel reads that as loss: it sends the whole
	// stretch again and slows down, for packets that then arrive anyway.
	// Measured on a kernel path, a wait of one and a half round trips gave
	// up on thousands of packets a run, nearly all of which arrived
	// afterwards, and carried less than half as much as this one.
	//
	// HoldMax is what a lane that has died without closing costs: one
	// stall of that length, once.
	HoldBase = 200 * time.Millisecond
	HoldMax  = time.Second

	// IdleHoldMin and IdleHoldMax bound the wait for lanes that were
	// already quiet when a gap appeared: one and a half round trips within
	// them. A lane counts as quiet if it had delivered nothing in order
	// that was over lightMax for two of its round trips (and at least
	// activeMin) before the gap.
	IdleHoldMin = 20 * time.Millisecond
	IdleHoldMax = 150 * time.Millisecond
	activeMin   = 50 * time.Millisecond
	// expireGap is the least time between two runs of the hold timer.
	expireGap = time.Millisecond
	// lightMax is the largest packet that is no sign of a transfer: a
	// WireGuard packet around 560 bytes, as a game or a call sends. A TCP
	// connection that learns no larger size sends 576, which are 608 here.
	lightMax = 592

	// maxHeld is the most packets waiting at once. Past it the oldest gap
	// is given up on early.
	maxHeld = 8192
	// maxHeldBytes is the most the waiting packets may come to. The count
	// alone doesn't bound the memory: a DATA frame carries up to 64 KiB,
	// where a WireGuard packet at a 1500-byte MTU is 1536, so 8192 of them
	// can be half a gigabyte rather than the 12 MiB the count was chosen
	// for. A sender that fills this is holding up its own tunnel.
	maxHeldBytes = 16 << 20
	// maxHoldable is the largest packet that is held for the ones before
	// it. A WireGuard data packet is 32 bytes around a payload padded to a
	// multiple of 16, so this is one at a 9000-byte MTU: six times what the
	// 1500 the apps allow gives, and far beyond any path that carries a
	// tunnel. Anything larger goes on as it arrives, like a packet that
	// isn't WireGuard data, instead of filling the queue.
	maxHoldable = 32 + 9008
	// maxFlows is how many WireGuard keys are tracked at once: during a
	// rekey the old and new keys overlap.
	maxFlows = 8
	// startWindow: a key seen for the first time with a counter below this
	// is taken to be new, and its packets wait for counter 0.
	startWindow = 64
	// maxJump is a counter so far ahead that the flow is restarted there
	// rather than waited for.
	maxJump = 1 << 16

	wgTransport    = 4  // WireGuard message type for data
	wgTransportMin = 32 // header and authentication tag, no payload
)

// HoldFor returns how long a packet arriving on a lane with this round
// trip may wait for the packets before it.
func HoldFor(rtt time.Duration) time.Duration {
	return min(4*max(rtt, 0)+HoldBase, HoldMax)
}

// IdleHoldFor returns how long a packet arriving on a lane with this round
// trip waits for the packets before it when every lane that could still
// deliver them was already quiet.
func IdleHoldFor(rtt time.Duration) time.Duration {
	return min(max(rtt+rtt/2, IdleHoldMin), IdleHoldMax)
}

// Resequencer merges the WireGuard data packets arriving on several lanes
// back into counter order. Each lane pushes through its own Source. Small
// packets (DupMaxSize bytes or less: ACKs inside the tunnel, keepalives)
// and packets that are not WireGuard data are handed on at once, and so is
// a packet that turns up after it was given up on.
//
// It is safe for concurrent use. deliver is called with the Resequencer's
// lock held, one packet at a time, and must not call back into it.
type Resequencer struct {
	// Small, if above DupMaxSize, is the size up to which packets go on as they arrive: gaming
	// mode copies them onto two lanes, so one waiting for a stalled lane's packets wastes its copy.
	Small int
	// Flush, if set, is called once deliver has been given all there is for now: by Source.Flush at
	// the end of a burst, and after the timer or a closing lane has let packets go. It is called
	// without the Resequencer's lock, so a deliver that only gathers packets, for Flush to send
	// together, never makes one lane wait while another's are sent. Set it before the first Push.
	Flush func()

	deliver func(pkt []byte)

	mu      sync.Mutex
	flows   [maxFlows]reflow
	sources []*Source
	clock   uint64 // orders flows by last use
	held    int    // packets waiting, and what they come to
	heldSz  int
	timer   *time.Timer
	timerAt time.Time
	closed  bool
	stats   ResequencerStats
	bufs    sync.Pool
}

// Source is one lane's way into a Resequencer. The packets pushed through
// a Source must be in the order the lane carried them.
type Source struct {
	r      *Resequencer
	closed bool
	// past[i] is how far this lane has got in flow i: it will deliver no
	// held-back packet with a counter below past[i].next.
	past [maxFlows]horizon
	// last is when the lane last delivered a packet of a transfer, one of
	// over lightMax that keeps its order, and rtt its round trip then.
	last time.Time
	rtt  time.Duration
}

type horizon struct {
	next uint64
	ok   bool // the lane has carried a packet of this flow
}

type reflow struct {
	used  bool
	index uint32
	next  uint64 // the counter expected next
	seen  uint64
	// q[head:] names the waiting packets' places in pkts, ascending by
	// counter, all above next; free names the empty places. A packet stays
	// where it is put and only its number moves to make room for one that
	// comes before it. A lane can send counters in any order, and moving the
	// packets themselves, over a hundred bytes each, made one that sent them
	// backwards cost the node most of a megabyte of copying a packet.
	q    []int32
	head int
	pkts []heldPkt
	free []int32
	// While packets wait: the counter they began to wait for, when the
	// first of them arrived and when its short wait ends, and whether the
	// lanes have been looked at since (see quiet).
	gapNext uint64
	gapAt   time.Time
	gapSoon time.Time
	waiting bool
	checked bool
}

type heldPkt struct {
	ctr uint64
	// at is when the packet arrived. It waits until due for the packets
	// before it, or only until soon if the lanes they could be on were
	// already quiet.
	at, soon, due time.Time
	// buf is nil for a small packet that was handed on at once and is kept
	// only to mark its counter as seen, and for a packet the sender said
	// it dropped.
	buf []byte
	// lost marks a packet the sender said it dropped. It takes the
	// packet's place in the order, so nothing waits for it.
	lost bool
}

// ResequencerStats counts what the Resequencer has done.
type ResequencerStats struct {
	Held    uint64 // packets that arrived early and waited for earlier ones
	Skipped uint64 // missing packets given up on: lost, or later than the hold
	Late    uint64 // packets that arrived after being given up on, and duplicates
	Lost    uint64 // packets the sender said it had dropped, which nothing waited for
}

// NewResequencer returns a Resequencer that hands packets to deliver.
func NewResequencer(deliver func(pkt []byte)) *Resequencer {
	r := &Resequencer{deliver: deliver}
	r.bufs.New = func() any { return make([]byte, 0, 2048) }
	return r
}

// Source adds a lane. Close it when the lane will deliver nothing more;
// until then the packets other lanes deliver ahead of a gap wait for it.
func (r *Resequencer) Source() *Source {
	s := &Source{r: r}
	r.mu.Lock()
	if r.closed {
		s.closed = true
	} else {
		r.sources = append(r.sources, s)
	}
	r.mu.Unlock()
	return s
}

// Push takes one packet from the lane, whose round trip is rtt. pkt is only
// read during the call.
func (s *Source) Push(pkt []byte, rtt time.Duration) {
	r := s.r
	idx, ctr, ok := transportHeader(pkt)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	if !ok {
		r.deliver(pkt)
		return
	}
	fi := r.flow(idx, ctr)
	f := &r.flows[fi]
	now := time.Now()
	// Small packets go out of turn (the scheduler may also duplicate them
	// onto a second lane), so they say nothing about how far a lane has got.
	ordered := len(pkt) > max(r.Small, DupMaxSize)
	// A packet too large to be WireGuard data is not waited for either.
	holdable := len(pkt) <= maxHoldable
	if ordered && !s.closed {
		if h := &s.past[fi]; !h.ok || ctr >= h.next {
			h.next, h.ok = ctr+1, true
		}
		if len(pkt) > lightMax {
			s.last, s.rtt = now, rtt
		}
	}
	switch {
	case ctr < f.next:
		r.stats.Late++
		r.deliver(pkt)
	case ctr == f.next:
		r.deliver(pkt)
		f.next++
		r.drain(f)
	case ctr-f.next > maxJump:
		r.flush(f)
		r.deliver(pkt)
		f.next = ctr + 1
	default:
		i, dup := f.find(ctr)
		if dup && !f.pkts[f.q[i]].lost {
			r.stats.Late++
			break
		}
		h := heldPkt{ctr: ctr, at: now, soon: now.Add(IdleHoldFor(rtt)), due: now.Add(HoldFor(rtt))}
		if ordered && holdable {
			h.buf = append(r.bufs.Get().([]byte)[:0], pkt...)
			r.stats.Held++
			r.heldSz += len(h.buf)
		} else {
			r.deliver(pkt)
		}
		if dup {
			// The sender said it had dropped this one, and sent it
			// after all.
			p := &f.pkts[f.q[i]]
			r.heldSz -= len(p.buf)
			*p = h
		} else {
			f.insert(i, h)
			r.held++
		}
		r.trim()
		if f.len() > 0 {
			r.schedule(h.due)
		}
	}
	if ordered {
		r.settle(fi)
	}
	r.regap(f, true)
}

// Flush says that everything the lane has received so far has been pushed.
func (s *Source) Flush() { s.r.flushed() }

func (r *Resequencer) flushed() {
	if r.Flush != nil {
		r.Flush()
	}
}

// Lost takes the sender's word, received on a lane whose round trip is rtt,
// that it dropped count packets of the key idx from counter ctr on and will
// never send them. They keep their places in the order, so the packets
// behind them go on as soon as everything earlier has arrived: a packet
// that is still on its way on a lane is worth waiting for, and one that is
// not coming is not.
func (s *Source) Lost(idx uint32, ctr uint64, count uint32, rtt time.Duration) {
	r := s.r
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || count == 0 {
		return
	}
	fi := r.flow(idx, ctr)
	f := &r.flows[fi]
	now := time.Now()
	due := now.Add(HoldFor(rtt))
loop:
	for c, end := ctr, ctr+uint64(min(count, maxHeld)); c < end; c++ {
		switch {
		case c < f.next:
			continue
		case c == f.next:
			f.next++
			r.drain(f)
		case c-f.next > maxJump:
			// Too far ahead to keep places for. Stop, but leave the queue
			// trimmed and the timer set, as every other way out does.
			break loop
		default:
			i, dup := f.find(c)
			if dup {
				continue
			}
			f.insert(i, heldPkt{ctr: c, at: now, soon: now.Add(IdleHoldFor(rtt)), due: due, lost: true})
			r.held++
		}
		r.stats.Lost++
	}
	r.trim()
	if f.len() > 0 {
		r.schedule(due)
	}
	r.regap(f, true)
}

// trim gives up on the oldest gaps while the waiting packets are more, or
// come to more, than may wait at once.
//
// What it gives up on is the oldest gap of any flow, not of the flow a
// packet has just arrived on. The bounds are over every flow together, so
// a flow holding its share of them would otherwise cost every other flow
// its reordering: the flow that just received would be emptied, over and
// over, while the one holding the packets kept them.
func (r *Resequencer) trim() {
	for r.held > maxHeld || r.heldSz > maxHeldBytes {
		f := r.oldestWaiting()
		if f == nil {
			return
		}
		r.skipTo(f, 0)
		r.drain(f)
	}
}

// oldestWaiting is the flow whose first waiting packet arrived first, or
// nil if nothing is waiting.
func (r *Resequencer) oldestWaiting() *reflow {
	var out *reflow
	for i := range r.flows {
		f := &r.flows[i]
		if f.len() == 0 {
			continue
		}
		if out == nil || f.at(0).at.Before(out.at(0).at) {
			out = f
		}
	}
	return out
}

// Close tells the Resequencer the lane will deliver nothing more, so no
// packet waits for it again.
func (s *Source) Close() {
	r := s.r
	defer r.flushed()
	r.mu.Lock()
	defer r.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	for i, o := range r.sources {
		if o == s {
			r.sources = append(r.sources[:i], r.sources[i+1:]...)
			break
		}
	}
	if r.closed {
		return
	}
	for fi := range r.flows {
		r.settle(fi)
		r.regap(&r.flows[fi], true)
	}
}

// Stats returns the Resequencer's counters.
func (r *Resequencer) Stats() ResequencerStats {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stats
}

// Close drops anything held and stops delivering.
func (r *Resequencer) Close() {
	defer r.flushed()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	if r.timer != nil {
		r.timer.Stop()
	}
	for i := range r.flows {
		r.flows[i] = reflow{}
	}
	for _, s := range r.sources {
		s.closed = true
	}
	r.sources = nil
	r.held, r.heldSz = 0, 0
}

// transportHeader reads a WireGuard data packet's key index and counter.
func transportHeader(pkt []byte) (uint32, uint64, bool) {
	if len(pkt) < wgTransportMin || binary.LittleEndian.Uint32(pkt) != wgTransport {
		return 0, 0, false
	}
	return binary.LittleEndian.Uint32(pkt[4:]), binary.LittleEndian.Uint64(pkt[8:]), true
}

// flow finds the slot of the flow for a key index, starting one if needed.
func (r *Resequencer) flow(idx uint32, ctr uint64) int {
	r.clock++
	free, oldest := -1, -1
	for i := range r.flows {
		f := &r.flows[i]
		switch {
		case f.used && f.index == idx:
			f.seen = r.clock
			return i
		case !f.used:
			if free < 0 {
				free = i
			}
		case oldest < 0 || f.seen < r.flows[oldest].seen:
			oldest = i
		}
	}
	i := free
	if i < 0 {
		i = oldest
		r.flush(&r.flows[i])
	}
	f := &r.flows[i]
	*f = reflow{used: true, index: idx, seen: r.clock, q: f.q[:0], pkts: f.pkts[:0], free: f.free[:0]}
	if ctr >= startWindow {
		f.next = ctr
	}
	for _, s := range r.sources {
		s.past[i] = horizon{}
	}
	return i
}

// settle gives up on the gaps in a flow that no lane can still fill: every
// lane has already delivered something beyond them.
func (r *Resequencer) settle(fi int) {
	f := &r.flows[fi]
	for f.used && f.len() > 0 {
		// The lowest counter any lane might still deliver.
		low := uint64(math.MaxUint64)
		for _, s := range r.sources {
			h := s.past[fi]
			if !h.ok {
				return // a lane that has shown nothing yet could hold anything
			}
			low = min(low, h.next)
		}
		if low <= f.next {
			return
		}
		to := min(low, f.at(0).ctr)
		r.stats.Skipped += to - f.next
		f.next = to
		if to != f.at(0).ctr {
			return
		}
		r.drain(f)
	}
}

func (f *reflow) len() int { return len(f.q) - f.head }

// at is the k-th waiting packet. The pointer is good until the next insert.
func (f *reflow) at(k int) *heldPkt { return &f.pkts[f.q[f.head+k]] }

// find returns where in q ctr belongs, and whether it is already there.
// Packets mostly arrive in order, so it looks at the end first.
func (f *reflow) find(ctr uint64) (int, bool) {
	if n := len(f.q); n == f.head || f.pkts[f.q[n-1]].ctr < ctr {
		return n, false
	}
	i, dup := slices.BinarySearchFunc(f.q[f.head:], ctr, func(at int32, ctr uint64) int {
		return cmp.Compare(f.pkts[at].ctr, ctr)
	})
	return f.head + i, dup
}

func (f *reflow) insert(i int, h heldPkt) {
	var at int32
	if n := len(f.free); n > 0 {
		at, f.free = f.free[n-1], f.free[:n-1]
		f.pkts[at] = h
	} else {
		at = int32(len(f.pkts))
		f.pkts = append(f.pkts, h)
	}
	f.q = slices.Insert(f.q, i, at)
}

// release hands on a held packet, if it wasn't handed on already.
func (r *Resequencer) release(h heldPkt) {
	if h.buf != nil {
		r.deliver(h.buf)
		r.bufs.Put(h.buf[:0])
	}
}

// drain hands on the packets that are now in order.
func (r *Resequencer) drain(f *reflow) {
	k := 0
	for k < f.len() && f.at(k).ctr == f.next {
		r.release(*f.at(k))
		f.next++
		k++
	}
	r.dropFront(f, k)
}

// skipTo gives up on every gap before the flow's n-th waiting packet and
// hands on the packets up to and including it.
func (r *Resequencer) skipTo(f *reflow, n int) {
	for k := 0; k <= n; k++ {
		h := *f.at(k)
		r.stats.Skipped += h.ctr - f.next
		r.release(h)
		f.next = h.ctr + 1
	}
	r.dropFront(f, n+1)
}

// flush hands on everything the flow holds, giving up on its gaps.
func (r *Resequencer) flush(f *reflow) {
	if f.len() > 0 {
		r.skipTo(f, f.len()-1)
	}
}

func (r *Resequencer) dropFront(f *reflow, k int) {
	if k == 0 {
		return
	}
	for _, at := range f.q[f.head : f.head+k] {
		r.heldSz -= len(f.pkts[at].buf)
		f.pkts[at] = heldPkt{}
		f.free = append(f.free, at)
	}
	f.head += k
	r.held -= k
	switch {
	case f.head == len(f.q):
		f.q, f.head = f.q[:0], 0
		f.pkts, f.free = f.pkts[:0], f.free[:0]
	case f.head >= 256 && f.head >= len(f.q)/2:
		n := copy(f.q, f.q[f.head:])
		f.q, f.head = f.q[:n], 0
	}
}

// schedule makes sure the timer fires by due.
func (r *Resequencer) schedule(due time.Time) {
	if !r.timerAt.IsZero() && !due.Before(r.timerAt) {
		return
	}
	r.timerAt = due
	d := time.Until(due)
	if r.timer == nil {
		r.timer = time.AfterFunc(d, r.expire)
	} else {
		r.timer.Reset(d)
	}
}

// regap notes, after anything that may have moved a flow on, what its
// packets are now waiting for. With timer set it makes sure the timer fires
// when the short wait for that ends.
func (r *Resequencer) regap(f *reflow, timer bool) {
	if !f.used || f.len() == 0 {
		f.waiting = false
		return
	}
	if f.waiting && f.gapNext == f.next {
		return
	}
	h := f.at(0)
	f.waiting, f.checked = true, false
	f.gapNext, f.gapAt, f.gapSoon = f.next, h.at, h.soon
	if timer {
		r.schedule(f.gapSoon)
	}
}

// quiet reports whether every lane that could still deliver what flow fi
// is waiting for was already quiet when the wait began: it had delivered
// nothing in order for a while, or nothing larger than a game's packets.
// Such a lane is idle, not recovering, and what is missing was most likely
// on a lane that has gone. Or it is recovering, and has no transfer to
// spare the gap.
func (r *Resequencer) quiet(fi int) bool {
	f := &r.flows[fi]
	for _, s := range r.sources {
		if h := s.past[fi]; h.ok && h.next > f.next {
			continue // it has passed the gap
		}
		if !s.last.Before(f.gapAt.Add(-max(2*s.rtt, activeMin))) {
			return false
		}
	}
	return true
}

// expire hands on every packet whose hold has run out, with the packets
// before it, and gives up on the gaps between them. A packet at the front
// that has waited out the short hold goes too if the lanes are quiet.
func (r *Resequencer) expire() {
	defer r.flushed()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.timerAt = time.Time{}
	if r.closed {
		return
	}
	now := time.Now()
	var next time.Time
	sooner := func(t time.Time) {
		if next.IsZero() || t.Before(next) {
			next = t
		}
	}
	for i := range r.flows {
		f := &r.flows[i]
		if !f.used {
			continue
		}
		for f.len() > 0 {
			last := -1
			for k, at := range f.q[f.head:] {
				if !f.pkts[at].due.After(now) {
					last = k
				}
			}
			if last >= 0 {
				r.skipTo(f, last)
				r.drain(f)
				r.regap(f, false)
				continue
			}
			if f.waiting && !f.checked && !f.gapSoon.After(now) {
				f.checked = true
				if r.quiet(i) {
					r.skipTo(f, 0)
					r.drain(f)
					r.regap(f, false)
					continue
				}
			}
			break
		}
		for _, at := range f.q[f.head:] {
			sooner(f.pkts[at].due)
		}
		if f.len() > 0 && f.waiting && !f.checked {
			sooner(f.gapSoon)
		}
	}
	// expire looks at every waiting packet, and a sender can have them fall
	// due one right after another, so it is not run back to back.
	if !next.IsZero() {
		if soonest := now.Add(expireGap); next.Before(soonest) {
			next = soonest
		}
		r.schedule(next)
	}
}
