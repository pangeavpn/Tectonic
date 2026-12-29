package server

import (
	"cmp"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pangeavpn/tectonic/lane"
	"github.com/pangeavpn/tectonic/sched"
	"github.com/pangeavpn/tectonic/shape"
	"github.com/pangeavpn/tectonic/wire"
)

const (
	// laneSlack lets a session briefly run more lanes than max_lanes while
	// the client swaps an old lane for its replacement.
	laneSlack       = 2
	pendingMax      = 128
	pendingBytesMax = 256 << 10
	// wgReadBuffer is what a session reads WireGuard's datagrams into. Any
	// WireGuard packet at a 9000-byte MTU fits, six times what nodes are
	// set up with, and one that does not makes the session read into more
	// (see readWireGuard). Every session keeps this for as long as it
	// lives, so it is not simply the largest datagram there can be.
	wgReadBuffer = 10 << 10
)

// session belongs to a device, not to a connection: lanes join and leave,
// and the session lives on for the resume window after the last one goes
// (design §4, step 7).
type session struct {
	s   *Server
	id  wire.SessionID
	seq uint64 // when it started, in the order of the node's sessions
	// joined is when a lane last logged in to the session, in unix nanos.
	// Lanes are short-lived, so a session in use takes a new one every
	// minute or two and a session nothing is using does not. It is what
	// the per-key limit ends the oldest of (see admitLocked), and it is
	// read without the session's lock.
	joined   atomic.Int64
	keyID    wire.KeyID
	cellular bool
	udp      *net.UDPConn
	sched    sched.Scheduler
	reseq    *sched.Resequencer
	// limit holds what the session sends to what its path delivers.
	limit sched.Limiter
	done  chan struct{}

	mu        sync.Mutex
	lanes     []*laneInfo
	pending   [][]byte // downlink held while no lane is up
	pendingSz int
	expire    *time.Timer
	closed    bool
}

type laneInfo struct {
	l        *lane.Lane
	lastRecv uint64
	quietAt  time.Time
}

// startLane logs a connection into its session and starts it as a lane.
func (s *Server) startLane(conn, raw net.Conn, r io.Reader, h wire.Hello) bool {
	ss, err := s.attach(h)
	if err != nil {
		if !errors.Is(err, errFull) { // said once a minute already
			s.log.Warn("cannot open session", "err", err)
		}
		return false
	}
	maxLanes := s.cfg.MaxLanes
	if h.Cellular() {
		maxLanes = s.cfg.MaxLanesCellular
	}
	ss.limit.SetCapped(h.Capped()) // the client's newest finding about the path
	w := wire.Welcome{
		SessionID:    ss.id,
		MaxLanes:     uint8(maxLanes),
		ResumeWindow: s.cfg.ResumeWindow,
		Profile:      s.profile.ID,
	}
	src := ss.reseq.Source()
	urgent := 0
	if h.Redundant() {
		urgent = sched.RedundantMaxSize
	}
	l := lane.New(conn, r, lane.Options{
		Role:       lane.Server,
		Planner:    shape.NewPlanner(s.lanePlannerProfile()),
		Raw:        raw,
		InitialRTT: ss.baseRTT(),
		Limiter:    &ss.limit,
		Urgent:     urgent,
		NoRest:     s.cfg.NoRest,
		Logger:     s.log,
		Handler: lane.Handler{
			Data: func(l *lane.Lane, pkt []byte) { src.Push(pkt, l.BaseRTT()) },
			Lost: func(l *lane.Lane, lost wire.Lost) { src.Lost(lost.Index, lost.Counter, lost.Count, l.BaseRTT()) },
			// Nothing more will arrive on the lane, so the packets other
			// lanes deliver no longer wait for it.
			End:  func(*lane.Lane) { src.Close() },
			Idle: func(*lane.Lane) { src.Flush() },
			Retire: func(*lane.Lane) {
				ss.refresh()
			},
			Close: func(*lane.Lane, wire.CloseReason) {
				// The client ended the session: drop it now rather than
				// wait out the resume window.
				go ss.abort()
			},
		},
	})
	if !ss.add(l, maxLanes) {
		src.Close()
		l.Close()
		return false
	}
	s.lanes.Add(1)
	go func() {
		<-l.Done()
		src.Close()
		s.lanes.Add(-1)
		ss.remove(l)
	}()
	if err := l.Start(wire.AppendFrame(nil, wire.TypeWelcome, w.AppendBody(nil))); err != nil {
		return true // the lane has ended; its watcher removes it
	}
	ss.refresh()
	ss.flush()
	return true
}

// attach finds the session a HELLO joins or creates a new one. Joining
// needs the session_id and the same key_id that created it, so a leaked
// session_id is useless on its own. A join that can't be honoured (the
// session expired, say) gets a new session, and the client adopts it.
func (s *Server) attach(h wire.Hello) (*session, error) {
	s.mu.Lock()
	if h.Join() && !h.SessionID.IsZero() {
		if ss := s.sessions[h.SessionID]; ss != nil && ss.keyID == h.KeyID && ss.alive() {
			s.mu.Unlock()
			return ss, nil
		}
	}
	// Refuse before anything is allocated for the session.
	_, full := s.admitLocked(h.KeyID)
	s.mu.Unlock()
	if full {
		return nil, s.refuseFull()
	}

	udp, err := net.DialUDP("udp", nil, s.wgAddr)
	if err != nil {
		return nil, err
	}
	if got := setSocketBuffers(udp); got > 0 && got < wgSocketBufferLow {
		s.bufWarn.Do(func() {
			s.log.Warn("the UDP socket to WireGuard has a small receive buffer, and will drop bursts; raise net.core.rmem_max or run with CAP_NET_ADMIN",
				"bytes", got, "wanted", wgSocketBuffer)
		})
	}
	ss := &session{s: s, keyID: h.KeyID, cellular: h.Cellular(), udp: udp, done: make(chan struct{})}
	ss.joined.Store(time.Now().UnixNano())
	ss.sched.Redundant = h.Redundant()
	ss.limit.Latency = h.Redundant()
	ss.limit.Bound = !s.cfg.NoBound
	toWG := newWGWriter(udp)
	ss.reseq = sched.NewResequencer(toWG.put)
	ss.reseq.Flush = toWG.flush
	if h.Redundant() {
		ss.reseq.Small = sched.RedundantMaxSize
	}
	ss.limit.Log = s.log.Debug
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		udp.Close()
		return nil, ErrServerClosed
	}
	victims, full := s.admitLocked(h.KeyID)
	if full {
		s.mu.Unlock()
		udp.Close()
		return nil, s.refuseFull()
	}
	for _, v := range victims {
		delete(s.sessions, v.id)
	}
	for {
		rand.Read(ss.id[:])
		if _, taken := s.sessions[ss.id]; !taken && !ss.id.IsZero() {
			break
		}
	}
	s.seq++
	ss.seq = s.seq
	s.sessions[ss.id] = ss
	s.mu.Unlock()
	for _, v := range victims {
		s.log.Debug("ending the session its key_id has used least recently", "key", keyTag(v.keyID), "limit", s.cfg.MaxSessionsPerKey)
		v.abort()
	}
	go ss.readWireGuard()
	s.log.Debug("session opened", "key", keyTag(h.KeyID))
	return ss, nil
}

// errFull is returned when the node holds as many sessions as it may.
var errFull = errors.New("server: the node holds as many sessions as it may")

// admitLocked decides on a new session for key. It returns the sessions of
// key's that must end to make room, or reports that the node is full: it
// holds MaxSessions and none of them would end. s.mu must be held.
//
// What ends is whatever has gone longest without a lane logging in, and
// not whatever started first. A device in use takes a new lane every
// minute or two, where a session left behind by a device that is asleep,
// or opened by whoever copied the credential, takes none: by the time the
// copy is costing the node its four sessions, the device's own is the one
// of the four that is still being used. Ending the first to start instead
// would always end the device's, however busy it was.
func (s *Server) admitLocked(key wire.KeyID) (victims []*session, full bool) {
	for _, ss := range s.sessions {
		if ss.keyID == key {
			victims = append(victims, ss)
		}
	}
	if n := len(victims) - (s.cfg.MaxSessionsPerKey - 1); n > 0 {
		slices.SortFunc(victims, func(a, b *session) int {
			if c := cmp.Compare(a.joined.Load(), b.joined.Load()); c != 0 {
				return c
			}
			return cmp.Compare(a.seq, b.seq)
		})
		victims = victims[:n]
	} else {
		victims = nil
	}
	return victims, len(s.sessions)-len(victims) >= s.cfg.MaxSessions
}

// refuseFull says, once a minute at most, that the node is refusing new
// sessions, and returns errFull.
func (s *Server) refuseFull() error {
	s.mu.Lock()
	say := time.Since(s.fullAt) >= time.Minute
	if say {
		s.fullAt = time.Now()
	}
	s.mu.Unlock()
	if say {
		s.log.Warn("refusing new sessions: the node holds as many as it may", "limit", s.cfg.MaxSessions)
	}
	return errFull
}

func (ss *session) alive() bool {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return !ss.closed
}

// add registers a lane. Past the lane limit plus slack for churn, the
// oldest lane is retired to make room.
func (ss *session) add(l *lane.Lane, maxLanes int) bool {
	ss.mu.Lock()
	if ss.closed {
		ss.mu.Unlock()
		return false
	}
	if ss.expire != nil {
		ss.expire.Stop()
		ss.expire = nil
	}
	now := time.Now()
	ss.joined.Store(now.UnixNano())
	ss.lanes = append(ss.lanes, &laneInfo{l: l, quietAt: now})
	var victim *lane.Lane
	if n := ss.liveLocked(); n > maxLanes+laneSlack {
		for _, li := range ss.lanes {
			if !li.l.Retiring() {
				victim = li.l
				break
			}
		}
	}
	// Retiring lanes count too. One whose peer has stopped reading never
	// finishes retiring: its writer waits on a full socket, so its linger
	// never starts. Each holds a descriptor and its buffers, and a client
	// that joined again and again without reading would pile them up.
	// Past as many retiring lanes as live ones, the oldest are closed.
	var stuck []*lane.Lane
	if extra := len(ss.lanes) - (2*maxLanes + laneSlack); extra > 0 {
		for _, li := range ss.lanes {
			if len(stuck) == extra {
				break
			}
			if li.l.Retiring() {
				stuck = append(stuck, li.l)
			}
		}
	}
	ss.mu.Unlock()
	if victim != nil {
		victim.Retire()
	}
	for _, l := range stuck {
		l.Close()
	}
	return true
}

// baseRTT is the least round trip among the session's lanes, which seeds a
// new lane's estimate; zero if there are none.
func (ss *session) baseRTT() time.Duration {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	var rtt time.Duration
	for _, li := range ss.lanes {
		if r := li.l.BaseRTT(); r > 0 && (rtt == 0 || r < rtt) {
			rtt = r
		}
	}
	return rtt
}

func (ss *session) liveLocked() int {
	n := 0
	for _, li := range ss.lanes {
		if !li.l.Retiring() {
			n++
		}
	}
	return n
}

// remove forgets a lane that has ended. When the last one goes, the
// session waits out the resume window for the client to come back.
func (ss *session) remove(l *lane.Lane) {
	ss.mu.Lock()
	for i, li := range ss.lanes {
		if li.l == l {
			// Copy rather than delete in place: close and abort iterate
			// over snapshots of this slice without the lock.
			ss.lanes = slices.Concat(ss.lanes[:i], ss.lanes[i+1:])
			break
		}
	}
	if len(ss.lanes) == 0 && !ss.closed && ss.expire == nil {
		ss.expire = time.AfterFunc(ss.s.cfg.ResumeWindow, ss.expireNow)
	}
	ss.mu.Unlock()
	ss.refresh()
}

func (ss *session) expireNow() {
	ss.mu.Lock()
	idle := len(ss.lanes) == 0
	ss.mu.Unlock()
	if idle {
		ss.s.log.Debug("session expired", "key", keyTag(ss.keyID))
		ss.abort()
	}
}

// refresh gives the scheduler every lane that takes DATA, newest first, as
// the client orders its end of them.
func (ss *session) refresh() {
	ss.mu.Lock()
	ls := make([]sched.Lane, 0, len(ss.lanes))
	for _, li := range slices.Backward(ss.lanes) {
		if !li.l.Retiring() {
			ls = append(ls, li.l)
		}
	}
	ss.mu.Unlock()
	ss.sched.SetLanes(ls)
}

// readWireGuard forwards WireGuard's datagrams to the client across the
// session's lanes, holding a few while no lane is up.
func (ss *session) readWireGuard() {
	buf := make([]byte, wgReadBuffer)
	for {
		n, err := ss.udp.Read(buf)
		if n == len(buf) && n < wire.MaxBodyLen {
			// Cut short, most likely, which Windows calls an error. It is
			// lost, but the next one that large is not.
			buf = make([]byte, wire.MaxBodyLen)
			continue
		}
		if err != nil {
			if ss.alive() {
				// A refused datagram (WireGuard restarting) is not fatal.
				if ne, ok := err.(net.Error); ok && !ne.Timeout() {
					select {
					case <-ss.done:
						return
					case <-time.After(10 * time.Millisecond):
					}
					continue
				}
			}
			return
		}
		pkt := buf[:n]
		if ss.sched.Send(pkt) || ss.sched.Len() > 0 {
			continue
		}
		ss.mu.Lock()
		if !ss.closed {
			ss.pending = append(ss.pending, append([]byte(nil), pkt...))
			ss.pendingSz += n
			for len(ss.pending) > pendingMax || ss.pendingSz > pendingBytesMax {
				ss.pendingSz -= len(ss.pending[0])
				ss.pending = ss.pending[1:]
			}
		}
		ss.mu.Unlock()
	}
}

// flush sends downlink that waited for a lane.
func (ss *session) flush() {
	ss.mu.Lock()
	pending := ss.pending
	ss.pending, ss.pendingSz = nil, 0
	ss.mu.Unlock()
	for _, pkt := range pending {
		ss.sched.Send(pkt)
	}
}

// close ends the session, telling the client why with CLOSE on one lane.
func (ss *session) close(reason wire.CloseReason) {
	ss.mu.Lock()
	lanes := ss.lanes
	ss.mu.Unlock()
	sent := false
	for _, li := range lanes {
		if !sent && !li.l.Retiring() {
			li.l.SendClose(reason)
			sent = true
			continue
		}
		li.l.Close()
	}
	if sent {
		// Let CLOSE go out before the session's lanes are torn down, for
		// two seconds in all.
		wait := time.NewTimer(2 * time.Second)
		defer wait.Stop()
	lanes:
		for _, li := range lanes {
			select {
			case <-li.l.Done():
			case <-wait.C:
				break lanes
			}
		}
	}
	ss.abort()
}

// abort tears the session down at once.
func (ss *session) abort() {
	ss.mu.Lock()
	if ss.closed {
		ss.mu.Unlock()
		return
	}
	ss.closed = true
	if ss.expire != nil {
		ss.expire.Stop()
	}
	lanes := ss.lanes
	ss.pending = nil
	ss.mu.Unlock()
	for _, li := range lanes {
		li.l.Close()
	}
	ss.sched.SetLanes(nil)
	ss.reseq.Close()
	ss.udp.Close()
	ss.s.mu.Lock()
	if ss.s.sessions[ss.id] == ss {
		delete(ss.s.sessions, ss.id)
	}
	ss.s.mu.Unlock()
	close(ss.done)
}

// reapIdle closes lanes that have received nothing for timeout: the client
// is gone, or a middlebox silently dropped the connection.
func (ss *session) reapIdle(timeout time.Duration) {
	now := time.Now()
	var dead []*lane.Lane
	ss.mu.Lock()
	for _, li := range ss.lanes {
		if r := li.l.Stats().BytesRecv; r != li.lastRecv {
			li.lastRecv, li.quietAt = r, now
		} else if now.Sub(li.quietAt) >= timeout {
			dead = append(dead, li.l)
		}
	}
	ss.mu.Unlock()
	for _, l := range dead {
		l.Close()
	}
}
