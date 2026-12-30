package sched

import (
	"cmp"
	"context"
	crand "crypto/rand"
	"errors"
	"log/slog"
	"math"
	"math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pangeavpn/tectonic/lane"
	"github.com/pangeavpn/tectonic/shape"
	"github.com/pangeavpn/tectonic/wire"
)

// PoolLane is a client lane as the pool sees it. *lane.Lane implements it.
type PoolLane interface {
	Lane
	Welcomed() <-chan struct{}
	Welcome() (wire.Welcome, bool)
	Done() <-chan struct{}
	Err() error
	Retire()
	SendClose(wire.CloseReason)
	Close() error
	Stats() lane.Stats
	RTT() time.Duration
	// BaseRTT is the lane's round trip without any queueing.
	BaseRTT() time.Duration
	// Suspect reports whether the lane's path seems to have died: it has heard nothing for far
	// longer than its round trip.
	Suspect() bool
	SetPlanner(*shape.Planner)
	// SetReceiveWindow holds what the node may have in flight on the lane to about n bytes, and reports
	// whether it can, and whether that is in force (see lane.Lane.SetReceiveWindow).
	SetReceiveWindow(n int) (can, done bool)
}

// DialRequest asks the dialer for one new lane.
type DialRequest struct {
	// Join is set when the lane should join SessionID; otherwise it starts
	// a new session.
	Join      bool
	SessionID wire.SessionID
	// TakeFirstPacket, when set, returns the datagram that must go out with
	// HELLO in the lane's first flight (or on the lane once it is up). Call
	// it once, as late as possible: the moment TLS completes.
	TakeFirstPacket func() []byte
	// InitialRTT seeds the new lane's RTT estimate from its siblings.
	InitialRTT time.Duration
	// Handler must be installed on the new lane: it delivers the lane's
	// packets and events to the pool.
	Handler lane.Handler
	// Planner is the session's current shaping profile, for the first
	// flight before WELCOME arrives.
	Planner *shape.Planner
	// Limiter is the session's send limit, to be installed on the lane.
	Limiter lane.Limiter
	// Capped has the lane's HELLO ask the node to stand its send limit down: the pool finds each
	// connection capped separately, or bounds what is on its way itself (PoolConfig.ReceiveRate).
	Capped bool
	// Reason says why the lane is wanted, for logs: "first", "pool",
	// "churn", "idle", "probe", "reopen" or "reconnect".
	Reason string
}

// DialFunc opens one lane. It may return before the lane's WELCOME arrives.
// An error wrapping ErrCredentialRejected stops the pool.
type DialFunc func(ctx context.Context, req DialRequest) (PoolLane, error)

// PoolConfig configures a Pool.
type PoolConfig struct {
	Dial DialFunc
	// Receive gets every datagram from the server, on the receiving lane's
	// goroutine. pkt is only valid during the call.
	Receive func(pkt []byte)
	// Profiles resolves the shaping profile WELCOME names.
	Profiles *shape.Set
	// Churn sets lane lifetimes and byte budgets; zero means the design's.
	Churn Churn
	// BaseLanes is how many lanes the pool runs while the tunnel is busy,
	// before throttle detection adds any. Zero means DefaultBaseLanes.
	//
	// It is the strongest thing a passive observer has to go on: a browser
	// holds one connection open to an origin, and lanes beyond the first
	// are what a count of connections per address sees. One lane is the
	// best cover and the slowest on a path that loses packets, where
	// separate congestion windows are what lanes are for.
	BaseLanes int
	// LoadLanes runs the lanes beyond the first only while the tunnel carries a load: browsing, like a
	// browser, holds one connection, and a download gets the lanes that carry it.
	LoadLanes bool
	// Redundant copies light traffic onto a second lane (Scheduler.Redundant).
	Redundant bool
	// ReceiveRate is what the network delivers at its fastest, in bytes a second. When set, the lanes
	// together offer the node a window for that rate (see fitWindows), except where that costs the session its
	// place beside somebody else's download (see windowTrial). They tell it to stand its own send limit down,
	// which makes room by holding the session to nine tenths of the path. That goes for open windows too: with
	// Redundant the limit gives the line to the other download, as the windows did.
	ReceiveRate float64
	Logger      *slog.Logger
	// DialTimeout bounds one lane dial. Zero means 20 s.
	DialTimeout time.Duration
}

// Errors the pool ends with.
var (
	// ErrCredentialRejected means the server closed the session because the
	// key_id expired or was revoked. The hub must issue a new one.
	ErrCredentialRejected = errors.New("sched: credential rejected by the server")
	// ErrPoolClosed is returned once the pool is closed.
	ErrPoolClosed = errors.New("sched: pool closed")
)

// DefaultBaseLanes is how many lanes a busy tunnel runs when nothing says
// otherwise.
const DefaultBaseLanes = 2

const (
	defaultMaxLanes = 6  // until WELCOME says otherwise
	pendingMax      = 64 // datagrams held while no lane is up
	pendingBytesMax = 256 << 10
	sampleEvery     = time.Second
	// overlapRTTs is how many round trips a replacement lane gets, at
	// least, before the lane it replaces retires: slow start takes about
	// ten to reach a few thousand packets a round trip.
	overlapRTTs = 16
	backoffMin  = 500 * time.Millisecond
	backoffMax  = 30 * time.Second
	// maxResumeWindow is the longest resume window the client takes from a
	// WELCOME. The server's default is a minute; the wire format allows 18
	// hours, and a client that honoured one would keep asking to rejoin a
	// session nothing remembers.
	maxResumeWindow = 10 * time.Minute
)

// activeTick is how often the pool re-plans while it has lanes. A variable
// so tests can run the pool faster.
var activeTick = 500 * time.Millisecond

// After a node says it is restarting, the pool dials about every
// shutdownRedial for shutdownRedialFor: a node update is back within seconds.
var (
	shutdownRedial    = time.Second
	shutdownRedialFor = 2 * time.Minute
)

// A dial that has gone dialStallRTTs round trips without returning, within dialStallMin and
// dialStallMax, has most likely lost its SYN: another may start beside it, up to maxDialing in all.
var (
	dialStallMin = 2 * time.Second
	dialStallMax = 5 * time.Second
)

const (
	dialStallRTTs = 6
	maxDialing    = 2
)

// Pool owns a client's lanes and the session they share.
type Pool struct {
	cfg   PoolConfig
	churn Churn
	log   *slog.Logger
	sched Scheduler
	reseq *Resequencer
	// limit holds what the session sends to what its path delivers (see
	// Limiter). Every lane shares it.
	limit Limiter

	ctx    context.Context
	cancel context.CancelFunc
	events chan func()
	kickCh chan struct{}
	done   chan struct{}

	lastActive atomic.Int64 // unix ns of the last non-keepalive packet either way
	lastKA     atomic.Int64 // unix ns of the last keepalive sent

	mu        sync.Mutex
	pending   [][]byte
	pendingSz int
	heldKA    []byte
	closing   bool
	closeLane PoolLane // the lane carrying CLOSE at shutdown

	sessionUp   chan struct{}
	sessionOnce sync.Once
	errMu       sync.Mutex
	err         error

	// Owned by the loop goroutine.
	lanes       map[*laneState]struct{}
	dialing     int
	dialAt      time.Time // when the newest dial under way began
	dialNet     *dialNet  // the network dials begin on, replaced when the device leaves it
	haveSession bool
	session     wire.SessionID
	ended       wire.SessionID // the last session the node closed
	welcome     wire.Welcome
	planner     *shape.Planner
	maxLanes    int
	baseLanes   int
	loadedOnly  bool // the lanes beyond the first open only under a load (see busyBase)
	lastLaneAt  time.Time
	backoff     time.Duration
	nextDial    time.Time
	restarting  time.Time     // until when a failed dial retries every shutdownRedial
	idleFor     time.Time     // the activity mark idleClose was drawn for
	idleClose   time.Duration // how long after it the last lane closes
	idleShrink  time.Duration // how long after the last real packet the pool shrinks to one lane
	lastReopen  time.Time     // when a lane was last opened for an idle tunnel
	dormantAt   time.Time
	reopenAfter time.Duration
	thr         *throttle
	lastSample  time.Time
	queue       deepQueue // what fitWindows knows of the queue on the path, and when it last looked
	looked      time.Time
	lookBusy    bool // the session was busy then
	windows     windowTrial
	fits        bool // a lane's window can be set, and fitting it makes a difference
	// recsGone is the records written by lanes that have ended, so the
	// total survives churn.
	recsGone uint64
	rng      *rand.Rand
	laneSeq  uint64
}

// laneState is the pool's view of one lane.
type laneState struct {
	l           PoolLane
	seq         uint64  // rises with every lane dialed: the newest lane has the highest
	src         *Source // the lane's way into the resequencer
	welcomed    bool
	session     wire.SessionID
	life        laneLife // when the lane is due to be replaced
	retiring    bool
	replacing   *laneState // the lane this one replaces, until it takes over
	handoverAt  time.Time  // the earliest the lane it replaces may retire
	idle        bool       // opened to replace an idle tunnel's last lane
	carried     uint64     // payload bytes either way when last looked at, once a replacement is up
	quietSince  time.Time  // since when that has not changed
	replacement bool       // a replacement for this lane is being dialed or is up
	stale       bool       // a new lane is to replace this one at once, for windowTrial
	moved       bool       // opened on a network the device has since left
	upAt        time.Time
	lastUp      uint64
	lastDown    uint64
	lookedAt    [2]uint64 // what it had received and sent when the pool last looked at the line
}

// dialNet is one network the device has been on, as the dials begun there see it.
type dialNet struct {
	ctx    context.Context
	cancel context.CancelFunc
}

func (p *Pool) newDialNet() *dialNet {
	ctx, cancel := context.WithCancel(p.ctx)
	return &dialNet{ctx: ctx, cancel: cancel}
}

// laneRef routes a lane's handler callbacks to its state, which only exists
// once the dial returns.
type laneRef struct {
	st          *laneState
	srcOnce     sync.Once
	src         *Source
	retired     bool
	closeReason *wire.CloseReason
}

// NewPool starts a pool. It begins connecting at once, so the session is
// usually up by the time WireGuard sends its first packet.
func NewPool(cfg PoolConfig) *Pool {
	log := cfg.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 20 * time.Second
	}
	loadedOnly := cfg.LoadLanes && !cfg.Redundant
	if cfg.BaseLanes <= 0 {
		cfg.BaseLanes = DefaultBaseLanes
	}
	var seed [32]byte
	crand.Read(seed[:])
	ctx, cancel := context.WithCancel(context.Background())
	p := &Pool{
		cfg:        cfg,
		churn:      cfg.Churn.withDefaults(),
		log:        log,
		ctx:        ctx,
		cancel:     cancel,
		events:     make(chan func(), 256),
		kickCh:     make(chan struct{}, 1),
		done:       make(chan struct{}),
		sessionUp:  make(chan struct{}),
		lanes:      map[*laneState]struct{}{},
		planner:    shape.NewPlanner(cfg.Profiles.Get(shape.DefaultID)),
		maxLanes:   defaultMaxLanes,
		baseLanes:  max(cfg.BaseLanes, 1),
		loadedOnly: loadedOnly,
		thr:        newThrottle(),
		rng:        rand.New(rand.NewChaCha8(seed)),
	}
	p.dialNet = p.newDialNet()
	p.windows.line, p.windows.rng = cfg.ReceiveRate, p.rng
	p.windows.anew()
	p.limit.Log = log.Debug
	p.limit.Latency = cfg.Redundant
	p.sched.Redundant = cfg.Redundant
	if cfg.Redundant {
		p.baseLanes = max(p.baseLanes, 2) // a copy needs a second lane to ride
	}
	p.reseq = NewResequencer(func(pkt []byte) {
		if cfg.Receive != nil {
			cfg.Receive(pkt)
		}
	})
	if cfg.Redundant {
		p.reseq.Small = RedundantMaxSize
	}
	p.lastActive.Store(time.Now().UnixNano())
	go p.loop()
	return p
}

// Send hands a WireGuard datagram to the scheduler. While no lane is up the
// datagram waits, briefly, for one; keepalives wait only while the tunnel is
// idle, and only the latest is kept.
func (p *Pool) Send(pkt []byte) {
	ka := shape.IsKeepalive(pkt)
	if ka {
		p.lastKA.Store(time.Now().UnixNano())
	} else {
		p.lastActive.Store(time.Now().UnixNano())
	}
	if p.sched.Send(pkt) || p.sched.Len() > 0 {
		return // sent, or every lane is full: drop like a congested link
	}
	p.mu.Lock()
	if p.closing {
		p.mu.Unlock()
		return
	}
	if ka {
		p.heldKA = append(p.heldKA[:0], pkt...)
	} else {
		p.pending = append(p.pending, append([]byte(nil), pkt...))
		p.pendingSz += len(pkt)
		for len(p.pending) > pendingMax || p.pendingSz > pendingBytesMax {
			p.pendingSz -= len(p.pending[0])
			p.pending = p.pending[1:]
		}
	}
	p.mu.Unlock()
	select {
	case p.kickCh <- struct{}{}:
	default:
	}
}

// NetworkChanged tells the pool the device has moved to another network, as a browser is told when
// its address changes: it opens lanes there at once, and the lanes it has go once those are up. It
// gives up the dials under way, as a browser does: one whose SYN went out on the old network can hang
// for its whole timeout, and two of those would hold up every dial on the new one.
func (p *Pool) NetworkChanged() {
	p.post(func() {
		p.backoff, p.nextDial = 0, time.Time{}
		p.dialNet.cancel()
		p.dialNet, p.dialing = p.newDialNet(), 0
		p.queue = deepQueue{} // the round trips of another path
		p.windows.anew()
		for st := range p.lanes {
			st.moved = true
		}
	})
}

// WaitSession blocks until the first lane has logged in, the pool fails, or
// ctx ends. A pool that has stopped with an error reports the error even if
// a session came up before.
func (p *Pool) WaitSession(ctx context.Context) error {
	if err := p.Err(); err != nil {
		return err
	}
	select {
	case <-p.sessionUp:
		return p.Err()
	case <-p.done:
		if err := p.Err(); err != nil {
			return err
		}
		return ErrPoolClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Err returns the error that stopped the pool, if any.
func (p *Pool) Err() error {
	p.errMu.Lock()
	defer p.errMu.Unlock()
	return p.err
}

// Done is closed when the pool has stopped.
func (p *Pool) Done() <-chan struct{} { return p.done }

// Close ends the session: it sends CLOSE on one lane and closes the rest.
func (p *Pool) Close() error {
	p.mu.Lock()
	already := p.closing
	p.closing = true
	p.mu.Unlock()
	if !already {
		p.post(func() { p.shutdown(nil) })
	}
	<-p.done
	p.mu.Lock()
	cl := p.closeLane
	p.mu.Unlock()
	if cl != nil {
		// Give CLOSE a moment to reach the server, then make sure.
		select {
		case <-cl.Done():
		case <-time.After(time.Second):
		}
		cl.Close()
	}
	return nil
}

// PoolStats is a snapshot of the pool.
type PoolStats struct {
	Lanes     int
	Dialing   int
	Session   wire.SessionID
	Throttled bool
	Extra     int // lanes added because per-connection throttling was detected
	Scheduler SchedulerStats
	// Resequencer counts how packets from the server were put back in
	// order.
	Resequencer ResequencerStats
	// Limit is the session's send limit.
	Limit LimiterStats
	// RecordsSent counts the TLS records the session's lanes have written,
	// the ones that ended included. It is what a passive observer counts,
	// where Scheduler.Sent counts what the tunnel carried.
	RecordsSent uint64
}

// Stats returns a snapshot of the pool.
func (p *Pool) Stats() PoolStats {
	ch := make(chan PoolStats, 1)
	if !p.post(func() {
		recs := p.recsGone
		for st := range p.lanes {
			recs += st.l.Stats().RecordsSent
		}
		ch <- PoolStats{
			Lanes: len(p.lanes), Dialing: p.dialing, Session: p.session,
			Throttled: p.thr.throttled, Extra: p.thr.extra, RecordsSent: recs,
			Scheduler: p.sched.Stats(), Resequencer: p.reseq.Stats(), Limit: p.limit.Stats(),
		}
	}) {
		return PoolStats{Scheduler: p.sched.Stats(), Resequencer: p.reseq.Stats(), Limit: p.limit.Stats()}
	}
	select {
	case s := <-ch:
		return s
	case <-p.done:
		return PoolStats{Scheduler: p.sched.Stats(), Resequencer: p.reseq.Stats(), Limit: p.limit.Stats()}
	}
}

// post runs f on the loop goroutine. It reports false once the pool is done.
func (p *Pool) post(f func()) bool {
	select {
	case p.events <- f:
		return true
	case <-p.done:
		return false
	}
}

func (p *Pool) loop() {
	defer close(p.done)
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case f := <-p.events:
			f()
		case <-p.kickCh:
		case <-timer.C:
		case <-p.ctx.Done():
			return
		}
		if p.ctx.Err() != nil {
			return
		}
		now := time.Now()
		next := min(p.maintain(now), p.fitWindows(now))
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(next)
	}
}

// shutdown ends every lane, sending CLOSE on one of them first so the
// server can drop the session at once rather than wait out the resume
// window.
func (p *Pool) shutdown(err error) {
	p.errMu.Lock()
	if p.err == nil {
		p.err = err
	}
	p.errMu.Unlock()
	p.mu.Lock()
	p.closing = true
	p.pending, p.heldKA = nil, nil
	p.mu.Unlock()
	p.sched.SetLanes(nil)
	p.reseq.Close()
	sentClose := false
	for st := range p.lanes {
		if !sentClose && st.welcomed && err == nil {
			st.l.SendClose(wire.CloseNormal)
			sentClose = true
			p.mu.Lock()
			p.closeLane = st.l
			p.mu.Unlock()
			continue
		}
		st.l.Close()
	}
	p.lanes = map[*laneState]struct{}{}
	p.cancel()
}

// maintain brings the pool to its target and returns when to run again.
func (p *Pool) maintain(now time.Time) time.Duration {
	p.mu.Lock()
	closing := p.closing
	nPending := len(p.pending)
	held := p.heldKA != nil
	p.mu.Unlock()
	if closing {
		return time.Hour
	}

	pl := p.planner
	lastActive := time.Unix(0, p.lastActive.Load())
	idleRef := lastActive
	if p.lastReopen.After(idleRef) {
		idleRef = p.lastReopen
	}
	if !p.idleFor.Equal(idleRef) {
		p.idleFor = idleRef
		hold := pl.IdleClose()
		p.idleClose = pl.IdleAfter() + hold
		if idleRef.Equal(lastActive) {
			// Real traffic began this idle period, not a lane reopened
			// for keepalives. Draw the moment in it at which the pool
			// shrinks to one lane: anywhere between the tunnel going idle
			// and its last lane closing. IdleAfter is fixed in a profile,
			// so shrinking the instant the tunnel goes idle put a
			// connection's close at the same offset from the last traffic
			// in every session.
			p.idleShrink = pl.IdleAfter() + time.Duration(p.rng.Float64()*float64(hold))
		}
	}
	// wake is how long until the next of those moments, so that the pool
	// acts at the moment drawn and not on its next tick after it: ticks
	// keep time from the pool's last event, a lane's WELCOME say, and a
	// close rounded to them sits on a half-second grid from it.
	wake := p.idleShrink - now.Sub(lastActive)
	if wake <= 0 {
		wake = p.idleClose - now.Sub(idleRef)
	}
	active := now.Sub(lastActive) < pl.IdleAfter() || nPending > 0
	live := 0
	for st := range p.lanes {
		// A suspect lane, or one left behind on the last network, is not counted, so one opens in its place.
		if !st.retiring && st.replacing == nil && !st.moved && !st.l.Suspect() {
			live++
		}
	}

	// How many lanes the pool wants.
	target := 0
	renew := false // the last lane has reached the end of its idle time and wants a replacement
	switch {
	case !p.haveSession:
		target = 1 // one lane until the session exists
	case active:
		extra := 0
		if now.Sub(p.lastSample) >= sampleEvery {
			extra = p.sampleThrottle(now, live)
			p.limit.SetCapped(p.thr.throttled)
		} else {
			extra = p.thr.extra
		}
		target = min(p.busyBase(now)+extra, p.maxLanes)
	case now.Sub(lastActive) < p.idleShrink:
		// Idle, but not yet for as long as was drawn for this idle period:
		// the pool keeps the lanes it has. It opens none, short of having
		// no lane at all, and nothing else treats the tunnel as active.
		target = max(1, min(live, p.baseLanes+p.thr.extra, p.maxLanes))
	case now.Sub(idleRef) < p.idleClose:
		target = 1 // idle: shrink to a single lane
	case p.liveCount() > 0 && time.Unix(0, p.lastKA.Load()).Sub(lastActive) >= pl.IdleAfter():
		// Idle long enough for the last lane to close, but WireGuard goes
		// on sending keepalives: it wants to be reached. The node can't
		// dial the client, so with no lane open a message to it would wait
		// for the next one. A fresh lane opens first and this one closes
		// after it, so there is always one, and none stays open for hours.
		target = 1
		if renew = live == 1; !renew {
			p.lastReopen = now // the one there is has died: the next starts afresh
		}
	default:
		// Idle long enough: close the last lane. While no lane is open,
		// keepalives are held, and a fresh lane carries them after a
		// browser-like pause.
		if live == 0 && p.dialing == 0 {
			if p.dormantAt.IsZero() {
				p.dormantAt = now
				p.reopenAfter = pl.IdleReopen()
			}
			if held && now.Sub(p.dormantAt) >= p.reopenAfter {
				p.lastReopen = now
				p.dormantAt = time.Time{}
				target = 1
			}
		}
	}
	if target > 0 {
		p.dormantAt = time.Time{}
	}
	// Open lanes up to the target, one dial at a time.
	if live+p.dialsAhead(now) < target && p.mayDial(now) {
		reason := "pool"
		switch {
		case live == 0 && !p.haveSession:
			reason = "first"
		case live == 0 && p.lastReopen.Equal(now):
			reason = "reopen"
		case live == 0:
			reason = "reconnect"
		case target > p.baseLanes && live >= p.baseLanes:
			reason = "probe"
		}
		p.dial(now, reason, nil)
	}

	// Once lanes on the new network carry the session, those left on the old one go.
	if live >= target {
		for st := range p.lanes {
			if st.moved {
				p.retire(st, "moved")
			}
		}
	}

	// Retire lanes beyond the target, oldest first.
	if excess := live - target; excess > 0 {
		for range excess {
			var oldest *laneState
			for st := range p.lanes {
				if st.retiring || st.replacing != nil || !st.welcomed {
					continue
				}
				if oldest == nil || st.upAt.Before(oldest.upAt) {
					oldest = st
				}
			}
			if oldest == nil {
				break
			}
			p.retire(oldest, "shrink")
		}
	}

	// Hand over from old lanes to replacements that have ramped up. An old
	// lane retires once the traffic has moved off it: it has carried
	// nothing for the length of the overlap. One still carrying traffic
	// stays, because the lanes left would have to grow to take its share,
	// and TCP outside slow start grows too slowly for the tunnel not to
	// stall meanwhile. It stays no longer than MaxOverlap, and not once it
	// has carried the most any lane's byte budget can be.
	//
	// An idle tunnel has no traffic to move, so there the moment is drawn
	// (see welcomed), and the pool wakes at it.
	for st := range p.lanes {
		old := st.replacing
		if old == nil || !st.welcomed {
			continue
		}
		wait := st.handoverAt.Sub(now)
		if wait > 0 && !st.idle {
			continue
		}
		if _, ok := p.lanes[old]; ok {
			s := old.l.Stats()
			if c := s.DataSent + s.DataRecv; c != old.carried || old.quietSince.IsZero() {
				old.carried, old.quietSince = c, now
			}
			if wait > 0 {
				if wake <= 0 || wait < wake {
					wake = wait
				}
				continue
			}
			quiet := now.Sub(old.quietSince) >= p.churn.Overlap
			overlap := p.churn.MaxOverlap
			if old.stale {
				overlap = min(overlap, windowOverlap)
			}
			spent := now.Sub(st.handoverAt) >= overlap ||
				p.churn.BytesMax > 0 && s.BytesSent+s.BytesRecv >= p.churn.BytesMax
			if !quiet && !spent {
				continue
			}
			p.retire(old, "churn")
		}
		st.replacing = nil
	}

	// Lane churn: replace lanes nearing the end of their lifetime, or of
	// their byte budget if they are old enough (see Churn), but not while
	// idle: an idle lane has a time of its own, drawn above.
	if (active || renew) && p.mayDial(now) {
		for st := range p.lanes {
			if !st.welcomed || st.retiring || st.replacement || st.replacing != nil {
				continue
			}
			s := st.l.Stats()
			if renew || st.stale || p.churn.due(st.life, now.Sub(st.upAt), s.BytesSent+s.BytesRecv) {
				reason := "churn"
				if renew {
					// The next lane's idle time runs from here. So does this
					// one's, should the dial fail.
					reason, p.lastReopen = "idle", now
				}
				st.replacement = true
				p.dial(now, reason, st)
				break
			}
		}
	}

	switch {
	case len(p.lanes) > 0 || p.dialing > 0:
		if wake > 0 {
			return min(activeTick, max(time.Millisecond, wake))
		}
		return activeTick
	case target > 0 || nPending > 0:
		// Waiting out a dial backoff.
		return max(time.Millisecond, p.nextDial.Sub(now))
	case held && !p.dormantAt.IsZero():
		return max(time.Millisecond, p.dormantAt.Add(p.reopenAfter).Sub(now))
	default:
		return time.Hour // nothing to do until a packet arrives
	}
}

// busyBase is how many lanes an active tunnel runs before throttle detection adds any. With the
// default count, a tunnel that carries no load runs one: a browser holds one connection to an origin.
func (p *Pool) busyBase(now time.Time) int {
	if p.loadedOnly && !p.thr.busy(now) {
		return 1
	}
	return p.baseLanes
}

// mayDial reports whether a dial may start at now: none is under way, or the newest has stalled.
func (p *Pool) mayDial(now time.Time) bool {
	switch {
	case now.Before(p.nextDial) || p.dialing >= maxDialing:
		return false
	case p.dialing == 0:
		return true
	}
	return p.stalled(now)
}

// dialsAhead is how many of the dials under way count toward the target: a stalled one does not.
func (p *Pool) dialsAhead(now time.Time) int {
	if p.dialing > 0 && p.stalled(now) {
		return p.dialing - 1
	}
	return p.dialing
}

// stalled reports whether the newest dial under way has gone longer than a dial takes.
func (p *Pool) stalled(now time.Time) bool {
	var rtt time.Duration
	for st := range p.lanes {
		if r := st.l.BaseRTT(); r > 0 && (rtt == 0 || r < rtt) {
			rtt = r
		}
	}
	return now.Sub(p.dialAt) >= min(max(dialStallRTTs*rtt, dialStallMin), dialStallMax)
}

// sampleThrottle measures each lane's throughput in the busier direction and
// feeds the throttle detector.
func (p *Pool) sampleThrottle(now time.Time, live int) int {
	dt := now.Sub(p.lastSample).Seconds()
	first := p.lastSample.IsZero()
	p.lastSample = now
	var up, down []laneRate
	var sumUp, sumDown float64
	for st := range p.lanes {
		if !st.welcomed || st.retiring {
			continue
		}
		s := st.l.Stats()
		if first || dt <= 0 || st.lastUp > s.DataSent || st.lastDown > s.DataRecv {
			st.lastUp, st.lastDown = s.DataSent, s.DataRecv
			continue
		}
		u := float64(s.DataSent-st.lastUp) / dt
		d := float64(s.DataRecv-st.lastDown) / dt
		st.lastUp, st.lastDown = s.DataSent, s.DataRecv
		settled := now.Sub(st.upAt) >= p.thr.settle
		up = append(up, laneRate{rate: u, settled: settled})
		down = append(down, laneRate{rate: d, settled: settled})
		sumUp += u
		sumDown += d
	}
	if first || p.windows.held > 0 { // the throttle rests during a try of the windows (see throttle.disturbed)
		return p.thr.extra
	}
	rates := down
	if sumUp > sumDown {
		rates = up
	}
	ready := live+p.dialing >= min(p.baseLanes+p.thr.extra, p.maxLanes) && p.dialing == 0
	return p.thr.update(now, rates, p.baseLanes, p.maxLanes, ready)
}

// dial opens a lane in the background. replaces is the lane it will take
// over from, for churn.
func (p *Pool) dial(now time.Time, reason string, replaces *laneState) {
	req := DialRequest{Reason: reason, Planner: p.planner, Limiter: &p.limit,
		Capped: p.thr.throttled || p.cfg.ReceiveRate > 0}
	if p.haveSession && (p.liveCount() > 0 || now.Sub(p.lastLaneAt) < p.welcome.ResumeWindow) {
		req.Join = true
		req.SessionID = p.session
	}
	var rtt time.Duration
	for st := range p.lanes {
		if r := st.l.BaseRTT(); r > 0 && (rtt == 0 || r < rtt) {
			rtt = r
		}
	}
	req.InitialRTT = rtt
	var taken []byte // read by dialed only after the dial returns
	if p.liveCount() == 0 {
		req.TakeFirstPacket = func() []byte {
			p.mu.Lock()
			defer p.mu.Unlock()
			if taken == nil && len(p.pending) > 0 {
				taken = p.pending[0]
				p.pendingSz -= len(taken)
				p.pending = p.pending[1:]
			}
			return taken
		}
	}
	ref := &laneRef{}
	req.Handler = lane.Handler{
		Data: func(l *lane.Lane, pkt []byte) {
			if !shape.IsKeepalive(pkt) {
				p.lastActive.Store(time.Now().UnixNano())
			}
			var rtt time.Duration
			if l != nil {
				rtt = l.BaseRTT()
			}
			p.source(ref).Push(pkt, rtt)
		},
		Lost: func(l *lane.Lane, lost wire.Lost) {
			var rtt time.Duration
			if l != nil {
				rtt = l.BaseRTT()
			}
			p.source(ref).Lost(lost.Index, lost.Counter, lost.Count, rtt)
		},
		// Nothing more will arrive on the lane, so the packets other lanes
		// deliver no longer wait for it.
		End: func(*lane.Lane) { p.source(ref).Close() },
		Retire: func(*lane.Lane) {
			p.post(func() {
				if ref.st == nil {
					ref.retired = true
					return
				}
				p.peerRetired(ref.st)
			})
		},
		Close: func(_ *lane.Lane, reason wire.CloseReason) {
			p.post(func() {
				if ref.st == nil {
					ref.closeReason = &reason
					return
				}
				p.sessionClosed(reason)
			})
		},
	}
	p.dialing++
	p.dialAt = now
	on := p.dialNet
	p.log.Debug("dialing lane", "reason", reason, "join", req.Join)
	go func() {
		ctx, cancel := context.WithTimeout(on.ctx, p.cfg.DialTimeout)
		l, err := p.cfg.Dial(ctx, req)
		cancel()
		if !p.post(func() { p.dialed(on, ref, req, replaces, l, err, taken) }) {
			p.source(ref).Close()
			if l != nil {
				l.Close()
			}
		}
	}()
}

// source returns the lane's way into the resequencer, adding it on first
// use: when the dial returns, or when the lane's first packet beats that.
func (p *Pool) source(ref *laneRef) *Source {
	ref.srcOnce.Do(func() { ref.src = p.reseq.Source() })
	return ref.src
}

func (p *Pool) liveCount() int {
	n := 0
	for st := range p.lanes {
		if !st.retiring {
			n++
		}
	}
	return n
}

// dialed registers a lane whose dial, begun on the network on, has returned.
func (p *Pool) dialed(on *dialNet, ref *laneRef, req DialRequest, replaces *laneState, l PoolLane, err error, taken []byte) {
	moved := on != p.dialNet // NetworkChanged has given the dial up, and stopped counting it
	if !moved {
		p.dialing--
	}
	now := time.Now()
	if errors.Is(err, ErrCredentialRejected) {
		// The dialer knows the credential is no good (it expired); no
		// amount of redialing will help.
		p.shutdown(err)
		return
	}
	if err != nil {
		p.source(ref).Close()
		p.requeue(taken)
		if !moved {
			p.dialFailed(now, err, req.Reason)
		}
		if replaces != nil {
			replaces.replacement = false
		}
		return
	}
	p.mu.Lock()
	closing := p.closing
	p.mu.Unlock()
	if closing {
		p.source(ref).Close()
		l.Close()
		return
	}
	p.laneSeq++
	st := &laneState{
		l:   l,
		seq: p.laneSeq,
		// The server may send on the lane from the moment it reads HELLO,
		// so from here on packets from other lanes wait for this one.
		src:   p.source(ref),
		life:  p.churn.draw(p.rng),
		upAt:  now,
		moved: moved,
		idle:  req.Reason == "idle",
		replacing: func() *laneState {
			if replaces != nil {
				if _, ok := p.lanes[replaces]; ok {
					return replaces
				}
			}
			return nil
		}(),
	}
	ref.st = st
	p.lanes[st] = struct{}{}
	p.thr.laneAdded(now)
	p.refreshScheduler()
	p.flushPending(req.Reason == "reopen")
	if ref.retired {
		p.peerRetired(st)
	}
	if ref.closeReason != nil {
		p.sessionClosed(*ref.closeReason)
		return
	}
	go func() {
		select {
		case <-l.Welcomed():
		case <-l.Done():
		}
		// A lane can be welcomed and die before this goroutine looks; it
		// still logged in, so report the WELCOME first.
		if _, ok := l.Welcome(); ok {
			p.post(func() { p.welcomed(st) })
		}
		<-l.Done()
		p.post(func() { p.laneDone(st) })
	}()
}

// requeue puts back the packet a failed dial took, so the next lane carries it, or the one that has
// come up beside the dial.
func (p *Pool) requeue(taken []byte) {
	if p.ctx.Err() != nil || len(taken) == 0 {
		return
	}
	p.mu.Lock()
	p.pending = append([][]byte{taken}, p.pending...)
	p.pendingSz += len(taken)
	p.mu.Unlock()
	if p.liveCount() > 0 {
		p.flushPending(false)
	}
}

func (p *Pool) dialFailed(now time.Time, err error, reason string) {
	if p.ctx.Err() != nil {
		return
	}
	delay := p.redialDelay(now)
	p.nextDial = now.Add(delay)
	p.log.Debug("lane dial failed", "reason", reason, "err", err, "retry_in", delay)
}

func (p *Pool) redialDelay(now time.Time) time.Duration {
	if now.Before(p.restarting) {
		return shutdownRedial*3/4 + time.Duration(p.rng.Int64N(int64(shutdownRedial)/2+1))
	}
	p.backoff = min(max(p.backoff*2, backoffMin), backoffMax)
	return p.backoff + time.Duration(p.rng.Int64N(int64(p.backoff)/4+1))
}

// clampWelcome holds what a WELCOME asks for to what the client will do.
// The login authenticates the node, but a node that is hostile or wrong
// says what it likes, and the wire format allows 255 lanes and an 18-hour
// resume window. The scheduler tracks maxLanes lanes, and a session the
// node has forgotten is worth rejoining for a minute or two, not a night.
func clampWelcome(w wire.Welcome) wire.Welcome {
	w.MaxLanes = uint8(min(max(1, int(w.MaxLanes)), maxLanes))
	w.ResumeWindow = min(max(w.ResumeWindow, 0), maxResumeWindow)
	return w
}

// welcomed records a lane's WELCOME.
func (p *Pool) welcomed(st *laneState) {
	if _, ok := p.lanes[st]; !ok {
		return
	}
	w, _ := st.l.Welcome()
	w = clampWelcome(w)
	if w.SessionID == p.ended {
		// It logged in before the node's CLOSE: adopting it would revive the session and its backoff.
		st.l.Close()
		return
	}
	st.welcomed = true
	st.session = w.SessionID
	st.upAt = time.Now()
	p.backoff = 0
	p.nextDial = time.Time{}
	p.restarting = time.Time{}
	if !p.haveSession || w.SessionID != p.session {
		if p.haveSession {
			// The session expired on the server and this lane started a
			// new one. Lanes still in the old session are dead weight.
			p.log.Debug("session replaced", "old", p.session, "new", w.SessionID)
			for other := range p.lanes {
				if other != st && other.welcomed && other.session != w.SessionID {
					p.retire(other, "old session")
				}
			}
		}
		p.haveSession = true
		p.session = w.SessionID
		p.welcome = w
		p.planner = shape.NewPlanner(p.cfg.Profiles.Get(w.Profile))
		p.maxLanes = int(w.MaxLanes)
		p.sessionOnce.Do(func() { close(p.sessionUp) })
	}
	if st.replacing != nil {
		// The replacement takes the traffic from now on, as fast as its
		// connection's slow start allows, while the old lane carries the
		// rest; the old lane goes once the new one has had time to ramp up.
		overlap := max(p.churn.Overlap, overlapRTTs*st.l.BaseRTT())
		if st.idle {
			// With no traffic to vary it, the old lane would close at the
			// same offset from the new one's login every time, for as long
			// as the device is idle.
			overlap += time.Duration(p.rng.Float64() * float64(p.churn.MaxOverlap))
		}
		st.handoverAt = time.Now().Add(overlap)
	}
	p.refreshScheduler()
}

// peerRetired handles RETIRE from the server: the lane takes no new DATA,
// and the pool opens a replacement on its next pass.
func (p *Pool) peerRetired(st *laneState) {
	st.retiring = true
	p.refreshScheduler()
}

// sessionClosed handles CLOSE from the server.
func (p *Pool) sessionClosed(reason wire.CloseReason) {
	p.log.Debug("server closed the session", "reason", reason)
	if reason == wire.CloseCredential {
		p.shutdown(ErrCredentialRejected)
		return
	}
	if reason == wire.CloseShutdown {
		p.restarting = time.Now().Add(shutdownRedialFor)
		p.backoff, p.nextDial = 0, time.Time{}
	}
	// The session is over; the next lane starts a new one.
	if p.haveSession {
		p.ended = p.session
	}
	p.haveSession = false
	for st := range p.lanes {
		st.l.Close()
	}
}

func (p *Pool) laneDone(st *laneState) {
	if _, ok := p.lanes[st]; !ok {
		return
	}
	delete(p.lanes, st)
	p.recsGone += st.l.Stats().RecordsSent
	st.src.Close()
	err := st.l.Err()
	if !st.welcomed && !st.moved { // one left on the last network says nothing about this one
		p.dialFailed(time.Now(), err, "login")
	}
	if st.replacing != nil {
		st.replacing.replacement = false // it still wants one
	}
	for other := range p.lanes {
		if other.replacing == st {
			other.replacing = nil // nothing left to replace
		}
	}
	if len(p.lanes) == 0 {
		p.lastLaneAt = time.Now()
	}
	p.refreshScheduler()
	p.log.Debug("lane gone", "err", err, "lanes", len(p.lanes))
}

func (p *Pool) retire(st *laneState, why string) {
	if st.retiring {
		return
	}
	st.retiring = true
	st.l.Retire()
	p.refreshScheduler()
	p.log.Debug("retiring lane", "why", why)
}

// refreshScheduler gives the scheduler every lane that takes DATA, newest
// first: a lane takes over the traffic as soon as it is up, while the lanes
// before it carry what it cannot yet. The server orders its end of the
// lanes the same way. A lane whose replacement is up comes last, so that
// little is left on it when it retires.
func (p *Pool) refreshScheduler() {
	var live []*laneState
	leaving := map[*laneState]bool{}
	for st := range p.lanes {
		if !st.retiring {
			live = append(live, st)
		}
		if st.replacing != nil && st.welcomed {
			leaving[st.replacing] = true
		}
	}
	slices.SortFunc(live, func(a, b *laneState) int {
		if leaving[a] != leaving[b] {
			if leaving[a] {
				return 1
			}
			return -1
		}
		return cmp.Compare(b.seq, a.seq)
	})
	ls := make([]Lane, len(live))
	for i, st := range live {
		ls[i] = st.l
	}
	p.sched.SetLanes(ls)
	if len(ls) > 0 {
		p.lastLaneAt = time.Now()
	}
}

// fitWindows shares one receive window among the lanes, so that the node can't have more on its way than
// the path and a queue of limitQueue hold, however many lanes there are. Without that queue a radio link,
// which delivers in bursts, runs dry between them. It returns how long until it wants to be called again.
//
// The lanes' own congestion control should see to that, but BBR doesn't: it sends up to twice what the
// path holds, and nearly three times while a lane starts. Behind a line whose queue is short, every such
// excess is lost, the packets behind the loss wait for it to be sent again, and the TCP connections
// inside the tunnel slow down for the wait. Measured on a 280 Mbit/s cable line with a queue of 25 ms,
// lanes that offered all the window they could left a tenth of it unused.
//
// The rate is a setting and not measured. A window worked out from what arrives also decides what
// arrives, and shrinks step by step once a round trip is longer than expected.
//
// Somebody else's download takes what the session leaves of the line. Where that shows, the lanes offer all they can
// (see windowTrial).
func (p *Pool) fitWindows(now time.Time) time.Duration {
	if p.cfg.ReceiveRate <= 0 {
		return time.Hour
	}
	var up []*laneState
	var rtt time.Duration
	for st := range p.lanes {
		if !st.welcomed || st.retiring {
			continue
		}
		up = append(up, st)
		if r := st.l.BaseRTT(); r > 0 && (rtt == 0 || r < rtt) {
			rtt = r
		}
	}
	if len(up) == 0 {
		return time.Hour
	}
	if rtt == 0 {
		return windowRetry // no lane has measured the path yet
	}
	next := time.Hour
	if p.lookAtLine(now, up) {
		next = windowRetry
	}
	each := int(p.cfg.ReceiveRate*(rtt+limitQueue).Seconds()) / len(up)
	less := each < lane.MaxReceiveWindow
	if !p.windows.on {
		each = math.MaxInt
	}
	p.fits = false
	for _, st := range up {
		can, done := st.l.SetReceiveWindow(each)
		p.fits = p.fits || can && less
		if !done {
			next = windowRetry
			if p.windows.on {
				p.queue.sure = 0 // a window that is still coming down explains a queue
			}
		}
	}
	return next
}

// lookAtLine has p.queue judge the round trips of the lanes that have delivered since the last look, and p.windows
// what they delivered. It reports whether the session is busy enough for another look in windowRetry.
func (p *Pool) lookAtLine(now time.Time, lanes []*laneState) (busy bool) {
	since := now.Sub(p.looked)
	if since < windowRetry {
		return p.lookBusy
	}
	p.looked = now
	var got, sent uint64
	var rtt time.Duration
	var stale bool
	for _, st := range lanes {
		stale = stale || st.stale
		s := st.l.Stats()
		if s.DataRecv > st.lookedAt[0] && !st.moved {
			got += s.DataRecv - st.lookedAt[0]
			p.queue.lane(now, st.l.BaseRTT())
			rtt = shorter(rtt, st.l.RTT())
		}
		sent += s.DataSent - st.lookedAt[1]
		st.lookedAt = [2]uint64{s.DataRecv, s.DataSent}
	}
	was := p.lookBusy
	p.lookBusy = float64(got) >= windowBusy*min(since, activeTick).Seconds()
	if !p.fits {
		return p.lookBusy // there are no windows to try
	}
	// It was busy all along, and not with an upload, which windows have nothing to do with.
	whole := p.lookBusy && was && since <= 3*windowRetry && got > sent
	if whole {
		p.queue.stretch(now, rtt, limitQueue)
	} else {
		p.queue.sure = 0
	}
	did, held, free := p.windows.step(now, float64(got), since, whole, p.queue.deep(now), stale)
	if did == windowsStay {
		return p.lookBusy
	}
	if did != windowsCost {
		p.thr.disturbed(now)
	}
	for _, st := range lanes {
		st.stale = did == windowsOpen
	}
	p.log.Debug("windows "+did.String(), "fitted_mbit", held*8/1e6, "open_mbit", free*8/1e6,
		"rtt", rtt, "nearest", p.queue.nearest, "until", p.windows.until.Sub(now))
	return p.lookBusy
}

// windowRetry is how soon fitWindows runs again while it waits for a round trip or for a lane's window
// to come down, or while a transfer runs.
const windowRetry = 100 * time.Millisecond

// windowBusy is how many bytes a second make a transfer: about 1 Mbit/s, since beside enough others in a deep
// queue a session with fitted windows gets only a few.
const windowBusy = 128 << 10

// flushPending sends what waited for a lane. A held keepalive goes too when
// the lane was opened for it.
func (p *Pool) flushPending(withKeepalive bool) {
	p.mu.Lock()
	pending := p.pending
	p.pending, p.pendingSz = nil, 0
	var ka []byte
	if withKeepalive {
		ka, p.heldKA = p.heldKA, nil
	}
	p.mu.Unlock()
	for _, pkt := range pending {
		p.sched.Send(pkt)
	}
	if ka != nil {
		p.sched.Send(ka)
	}
}
