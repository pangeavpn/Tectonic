package lane

import (
	"math"
	"slices"
	"time"

	"github.com/pangeavpn/tectonic/shape"
)

// With TCP_NOTSENT_LOWAT a lane's queue is meant to stay in the lane, but
// not all of it does. The kernel takes up to notSentLowat bytes it cannot
// send yet, and how fast it sends is the connection's business: a
// connection that has just opened, or carried little lately, may send ten
// segments and then nothing until they are acknowledged, a round trip
// later. A scheduler that only counts the lane's own queue, over a rate the
// lane reached at some earlier time, takes such a lane for an empty one and
// gives it packets that then wait a round trip in the kernel, while another
// lane had room. The receiver delivers in order, so the whole tunnel waits
// with them, and a TCP connection inside the tunnel that sees its round
// trip jump like that stops growing (HyStart).
//
// So the estimate is made from what the kernel says about the connection
// now (sockState), read again whenever the lane writes and at most every
// sockMaxAge while anything is in flight.

const (
	// sockMaxAge is how old the kernel's figures may be while the
	// connection has anything outstanding. A window opens and closes
	// within a round trip, and the scheduler picks a lane for every packet.
	sockMaxAge = time.Millisecond
	// A connection that has sat idle is taken to have at least this many
	// bytes of window left, as a new one has.
	idleWindow = initialWindow
	// A record holds no more than its connection sends in a thirty-second
	// of the round trip, within recordSpanMin and recordSpanMax. Nothing in
	// a TLS record can be used until all of it has arrived, so the first
	// packet in a record is late by as long as the record takes to send.
	// At 100 Mbit/s 16 KB take about a millisecond. A connection that has
	// just opened sends a few hundred kilobytes a second: 16 KB take it
	// tens of milliseconds, which is more than a TCP connection inside the
	// tunnel allows a round trip to grow by before it stops its slow start.
	recordSpanMin = time.Millisecond
	recordSpanMax = 4 * time.Millisecond
	// pacedAfter is how many times a connection must be seen holding back
	// bytes its window had room for before it is taken to pace its packets.
	pacedAfter = 3
	// queuedMin is the least a round trip must have risen above the
	// smallest seen, when a quarter of that is less, for the path to count
	// as queueing.
	queuedMin = 5 * time.Millisecond
	// See counts. Three stretches count, since a lane that rests (see rest.go) delivers next to nothing in
	// one or two.
	countedSpan = 100 * time.Millisecond
	// limitSegments is over how many of the last segments sent their size is averaged.
	limitSegments = 512
	countedQueue  = 100 * time.Millisecond
)

// sockState is what the kernel last said about a lane's connection.
type sockState struct {
	at time.Time
	// cwnd is the congestion window and inflight what is using it, both in
	// bytes; notsent is what has been written to the socket and not sent.
	cwnd, inflight, notsent float64
	// pacing is the rate the connection spaces its packets out at, in
	// bytes per second; zero if it doesn't, or isn't known to.
	pacing float64
	rtt    time.Duration
	// rto is the retransmission timeout: Linux halves the window of a
	// connection for each rto it sits idle.
	rto time.Duration
}

// empty reports whether the connection is known to hold nothing, on its way or not sent yet.
func (s *sockState) empty() bool {
	return s != nil && s.inflight == 0 && s.notsent == 0
}

// wait estimates how long it takes the connection to send the last of q
// more bytes given to it now, when its last send was idle ago.
//
// Two things hold bytes back. The window: what is beyond it leaves as
// acknowledgements come in, a window's worth each round trip. And pacing:
// a connection that spaces its packets out (see paces) sends at its pacing
// rate however much window it has.
func (s *sockState) wait(q float64, idle time.Duration) time.Duration {
	if s.cwnd <= 0 || s.rtt <= 0 {
		return 0
	}
	cwnd := s.cwnd
	if s.inflight == 0 && s.rto > 0 && cwnd > idleWindow {
		for d := idle; d > s.rto && cwnd > idleWindow; d -= s.rto {
			cwnd /= 2
		}
		cwnd = max(cwnd, idleWindow)
	}
	ahead := q + s.notsent
	var secs float64
	if room := max(cwnd-s.inflight, 0); ahead > room {
		secs = (ahead - room) / (cwnd / s.rtt.Seconds())
	}
	if s.pacing > 0 {
		secs = max(secs, ahead/s.pacing)
	}
	return time.Duration(secs * float64(time.Second))
}

// sendRate is the rate the connection is sending at, in bytes per second:
// its pacing rate, or without one a window each round trip.
func (s *sockState) sendRate() float64 {
	if s.pacing > 0 {
		return s.pacing
	}
	if s.rtt <= 0 {
		return 0
	}
	return s.cwnd / s.rtt.Seconds()
}

// recordLimit is the most bytes of frames a record on this connection
// should hold: what it sends in a thirty-second of the round trip (see
// recordSpanMin), and no more than a full record. Without pacing, whatever
// the window has room for leaves at once and can share a record. A record
// always takes one packet, however slow the connection.
func (s *sockState) recordLimit() int {
	rate := s.sendRate()
	if rate <= 0 {
		return shape.MaxRecord
	}
	span := min(max(s.rtt/32, recordSpanMin), recordSpanMax)
	limit := rate * span.Seconds()
	if s.pacing <= 0 {
		limit = max(limit, s.cwnd-s.inflight-s.notsent)
	}
	return int(min(limit, shape.MaxRecord))
}

// kernel returns what the kernel says about the lane's connection, reading
// it again if it is stale and may have changed. It returns nil where the
// platform doesn't say.
func (l *Lane) kernel(now time.Time) *sockState {
	s := l.sock.Load()
	if s == nil {
		return nil
	}
	if now.Sub(s.at) > sockMaxAge && (s.inflight > 0 || s.notsent > 0) {
		// One caller reads; the others go on with what there is. sockPoll goes by itself, since readings
		// that overlap can leave another time in it than in s.
		if at := l.sockPoll.Load(); now.UnixNano()-at > int64(sockMaxAge) && l.sockPoll.CompareAndSwap(at, now.UnixNano()) {
			if ns := l.readSock(now); ns != nil {
				return ns
			}
		}
	}
	return s
}

// readSock reads the connection's state from the kernel and records it.
func (l *Lane) readSock(now time.Time) *sockState {
	if l.rc == nil || !l.hasTCPInfo.Load() {
		return nil
	}
	ti, ok := readTCPInfo(l.rc)
	if !ok {
		return nil
	}
	return l.noteTCPInfo(ti, now)
}

// noteTCPInfo records what is true of the connection at this moment: its
// round trip, its window, and whether it is retransmitting.
func (l *Lane) noteTCPInfo(ti tcpInfo, now time.Time) *sockState {
	if ti.rtt > 0 {
		l.rttSampled.Store(true)
		l.srtt.Store(int64(ti.rtt))
		if ti.minRTT > 0 {
			l.minRTT.Store(int64(ti.minRTT))
		} else if m := l.minRTT.Load(); m == 0 || int64(ti.rtt) < m {
			l.minRTT.Store(int64(ti.rtt))
		}
	}
	l.pingMu.Lock()
	if !l.retransInit {
		l.retransInit = true
	} else if ti.retrans > l.lastRetransN {
		l.lastRetrans.Store(now.UnixNano())
	}
	l.lastRetransN = max(l.lastRetransN, ti.retrans)
	progress, report := l.progress(ti, now)
	l.pingMu.Unlock()
	if report {
		l.limit.Report(now, progress)
	}
	l.stalled.Store(ti.stalled)
	if ti.cwnd <= 0 {
		return nil
	}
	s := &sockState{
		at: now, cwnd: ti.cwnd, inflight: ti.inflight, notsent: ti.notsent,
		rtt: ti.rtt, rto: ti.rto,
	}
	if l.paces(ti) {
		s.pacing = ti.pacing
	}
	l.sock.Store(s)
	l.sockPoll.Store(now.UnixNano())
	l.noteBBR(now)
	return s
}

// paces reports whether the connection spaces its packets out. The kernel
// reports a pacing rate for every connection and enforces it for some: BBR
// asks for it, and so does a host whose queueing discipline is fq. A
// connection that is not paced sends whatever its window has room for at
// once, and treating it as paced would cut its records small for nothing.
//
// BBR is known by name when the lane is made. Otherwise a connection shows
// that it paces by holding back a segment or more that its window had room
// for; a few sightings settle it for the life of the lane.
func (l *Lane) paces(ti tcpInfo) bool {
	if l.paced.Load() >= pacedAfter {
		return true
	}
	if ti.mss > 0 && ti.notsent >= ti.mss && ti.cwnd-ti.inflight >= ti.notsent+ti.mss {
		return l.paced.Add(1) >= pacedAfter
	}
	return false
}

// progress works out what the connection has done since the lane last
// reported to the session's send limit, and whether there is anything to
// report. Called with pingMu held.
func (l *Lane) progress(ti tcpInfo, now time.Time) (Progress, bool) {
	if l.limit == nil || l.limLeft || ti.bytesSent == 0 {
		return Progress{}, false
	}
	first := !l.limInit
	if !first && (ti.bytesSent < l.limSent || ti.bytesResent < l.limResent || int32(ti.delivered-l.limDelivered) < 0) {
		// Readings are taken on several goroutines and can arrive out of
		// turn; an older one has nothing to add.
		return Progress{}, false
	}
	p := Progress{RTT: ti.rtt, MinRTT: ti.minRTT}
	if !first {
		p.Sent = ti.bytesSent - l.limSent
		p.Resent = ti.bytesResent - l.limResent
		// The kernel counts deliveries in segments, and not every segment
		// is full: take them at the size of the last few hundred sent.
		l.limBytes += float64(p.Sent)
		l.limSegs += float64(ti.segsSent - l.limSegsSent)
		if l.limSegs > limitSegments {
			l.limBytes, l.limSegs = l.limBytes/2, l.limSegs/2
		}
		size := ti.mss
		if l.limSegs > 0 {
			size = min(size, l.limBytes/l.limSegs)
		}
		p.Delivered = uint64(float64(ti.delivered-l.limDelivered) * size)
	}
	if p.Delivered > 0 {
		p.Since = max(now.Sub(l.limRead), 0)
	}
	l.limRead = now
	out := l.counts(ti.inflight+ti.notsent, float64(p.Delivered), ti.minRTT, now)
	p.Outstanding, l.limOut = out-l.limOut, out
	// A queue on the path shows as a round trip well above the least the
	// connection has seen.
	p.Queued = ti.minRTT > 0 && ti.rtt > ti.minRTT+max(ti.minRTT/4, queuedMin)
	l.limSent, l.limResent, l.limDelivered, l.limInit = ti.bytesSent, ti.bytesResent, ti.delivered, true
	l.limSegsSent = ti.segsSent

	// Acknowledgements keep arriving after the lane has stopped sending,
	// so what was delivered is worth reporting by itself.
	report := !first && (p.Sent > 0 || p.Delivered > 0) || p.Outstanding != 0
	if report && !l.limIn {
		p.Lanes, l.limIn = 1, true
	}
	return p, report
}

// counts returns how much of what the connection holds is to count against what the session may have on its
// way, when it has just delivered so much: no more than twice what a path that delivers as this one has
// lately would hold with a queue of countedQueue. A lane on a path that is fading or dead, or whose peer has
// stopped reading, holds what it holds for seconds or minutes, and the lanes that should take over from it
// would have no room. Called with pingMu held.
func (l *Lane) counts(holds, delivered float64, minRTT time.Duration, now time.Time) int64 {
	most := func() float64 {
		return 2 * slices.Max(l.limRates[:]) * (minRTT + countedQueue).Seconds()
	}
	// A lane that had next to nothing on its way and now sends in earnest is measured afresh: the first
	// bytes are not acknowledged for a round trip.
	little := max(most(), restBusy)
	if l.limIdle || l.limFrom.IsZero() || holds > little && l.limHeld <= little {
		l.limFrom, l.limGot = now.Add(minRTT), 0
		l.limRates = [3]float64{math.Inf(1)}
	}
	l.limIdle, l.limHeld = holds == 0, holds
	l.limGot += delivered
	if d := now.Sub(l.limFrom); d >= max(countedSpan, minRTT) {
		copy(l.limRates[1:], l.limRates[:])
		l.limRates[0] = l.limGot / d.Seconds()
		l.limFrom, l.limGot = now, 0
	}
	return int64(min(holds, most()))
}

// leaveLimit takes what the connection of a lane that has ended still held out of the session's count.
func (l *Lane) leaveLimit() {
	if l.limit == nil {
		return
	}
	l.pingMu.Lock()
	out, in := l.limOut, l.limIn
	l.limOut, l.limLeft = 0, true
	l.pingMu.Unlock()
	if in {
		l.limit.Report(time.Now(), Progress{Outstanding: -out, Lanes: -1})
	}
}
