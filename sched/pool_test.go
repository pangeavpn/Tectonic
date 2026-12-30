package sched

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pangeavpn/tectonic/lane"
	"github.com/pangeavpn/tectonic/shape"
	"github.com/pangeavpn/tectonic/wire"
)

// fakeLane is a PoolLane whose events the test drives.
type fakeLane struct {
	req   DialRequest
	first []byte

	mu          sync.Mutex
	sent        [][]byte
	retired     bool
	closeReason *wire.CloseReason
	welcome     wire.Welcome
	stats       lane.Stats
	suspect     atomic.Bool
	window      atomic.Int64
	queue       atomic.Int64 // added to its round trip
	coming      atomic.Bool  // its window is still coming down
	unfit       atomic.Bool  // its window can't be set
	sends       atomic.Bool  // what it receives is for an upload of ten times as much

	welcomed     chan struct{}
	welcomedOnce sync.Once
	done         chan struct{}
	doneOnce     sync.Once
	err          error
}

func newFakeLane(req DialRequest) *fakeLane {
	return &fakeLane{req: req, welcomed: make(chan struct{}), done: make(chan struct{})}
}

func (l *fakeLane) Send(pkt []byte) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.retired || l.isDone() {
		return false
	}
	l.sent = append(l.sent, append([]byte(nil), pkt...))
	l.stats.DataSent += uint64(len(pkt))
	return true
}
func (l *fakeLane) ETA(int) time.Duration     { return time.Millisecond }
func (l *fakeLane) Suspect() bool             { return l.suspect.Load() }
func (l *fakeLane) Retransmitting() bool      { return false }
func (l *fakeLane) Lost(wire.Lost) bool       { return true }
func (l *fakeLane) Welcomed() <-chan struct{} { return l.welcomed }
func (l *fakeLane) Welcome() (wire.Welcome, bool) {
	select {
	case <-l.welcomed:
		return l.welcome, true
	default:
		return wire.Welcome{}, false
	}
}
func (l *fakeLane) Done() <-chan struct{} { return l.done }
func (l *fakeLane) Err() error {
	select {
	case <-l.done:
		return l.err
	default:
		return nil
	}
}
func (l *fakeLane) Retire() {
	l.mu.Lock()
	l.retired = true
	l.mu.Unlock()
	l.end(nil)
}
func (l *fakeLane) SendClose(r wire.CloseReason) {
	l.mu.Lock()
	l.closeReason = &r
	l.mu.Unlock()
	l.end(lane.ErrSessionClosed)
}
func (l *fakeLane) Close() error { l.end(lane.ErrClosed); return nil }
func (l *fakeLane) Stats() lane.Stats {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.stats
}
func (l *fakeLane) RTT() time.Duration        { return 10*time.Millisecond + time.Duration(l.queue.Load()) }
func (l *fakeLane) BaseRTT() time.Duration    { return 10 * time.Millisecond }
func (l *fakeLane) SetPlanner(*shape.Planner) {}
func (l *fakeLane) SetReceiveWindow(n int) (can, done bool) {
	if l.unfit.Load() {
		return false, true
	}
	l.window.Store(int64(n))
	return true, !l.coming.Load()
}
func (l *fakeLane) isDone() bool {
	select {
	case <-l.done:
		return true
	default:
		return false
	}
}
func (l *fakeLane) end(err error) {
	l.doneOnce.Do(func() { l.err = err; close(l.done) })
}
func (l *fakeLane) doWelcome(sid byte) {
	l.welcome = wire.Welcome{MaxLanes: 6, ResumeWindow: time.Minute}
	l.welcome.SessionID[0] = sid
	l.welcomedOnce.Do(func() { close(l.welcomed) })
}
func (l *fakeLane) wasRetired() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.retired
}
func (l *fakeLane) sentCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.sent)
}

// carry records n bytes of payload arriving from the server on the lane.
func (l *fakeLane) carry(n uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.stats.DataRecv += n
	if l.sends.Load() {
		l.stats.DataSent += 10 * n
	}
}

// fakeDialer hands out fakeLanes and lets the test see each request.
type fakeDialer struct {
	lanes   chan *fakeLane
	gate    chan struct{} // if set, each dial waits for a token (the TLS handshake)
	mu      sync.Mutex
	welcome byte // if non-zero, lanes are welcomed into this session at once
	fail    int
	hang    int // the next dials that never return until given up on
}

func (d *fakeDialer) setWelcome(sid byte) {
	d.mu.Lock()
	d.welcome = sid
	d.mu.Unlock()
}

func newFakeDialer() *fakeDialer { return &fakeDialer{lanes: make(chan *fakeLane, 64)} }

func (d *fakeDialer) dial(ctx context.Context, req DialRequest) (PoolLane, error) {
	if d.gate != nil {
		select {
		case <-d.gate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	d.mu.Lock()
	if d.hang > 0 {
		d.hang--
		d.mu.Unlock()
		if req.TakeFirstPacket != nil {
			req.TakeFirstPacket() // it went out in a login nobody answers
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if d.fail > 0 {
		d.fail--
		d.mu.Unlock()
		return nil, errors.New("network down")
	}
	welcome := d.welcome
	d.mu.Unlock()
	l := newFakeLane(req)
	if req.TakeFirstPacket != nil {
		l.first = req.TakeFirstPacket()
	}
	if welcome != 0 {
		l.doWelcome(welcome)
	}
	d.lanes <- l
	return l, nil
}

func (d *fakeDialer) next(t *testing.T) *fakeLane {
	t.Helper()
	select {
	case l := <-d.lanes:
		return l
	case <-time.After(5 * time.Second):
		t.Fatal("no lane dialed")
		return nil
	}
}

func (d *fakeDialer) none(t *testing.T, within time.Duration) {
	t.Helper()
	select {
	case l := <-d.lanes:
		t.Fatalf("unexpected dial: %+v", l.req.Reason)
	case <-time.After(within):
	}
}

func fastTicks(t *testing.T) {
	old := activeTick
	activeTick = 10 * time.Millisecond
	t.Cleanup(func() { activeTick = old })
}

func testProfiles(t *testing.T, mod func(*shape.Profile)) *shape.Set {
	p := shape.Default()
	if mod != nil {
		mod(p)
	}
	s, err := shape.NewSet(p)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newTestPool(t *testing.T, d *fakeDialer, cfg PoolConfig) *Pool {
	fastTicks(t)
	cfg.Dial = d.dial
	if cfg.Profiles == nil {
		cfg.Profiles = testProfiles(t, nil)
	}
	p := NewPool(cfg)
	t.Cleanup(func() { p.Close() })
	return p
}

func wgInit() []byte {
	b := make([]byte, 148)
	b[0] = 1
	return b
}

func keepalive() []byte {
	b := make([]byte, 32)
	b[0] = 4
	return b
}

func TestPoolFirstPacketRidesTheFirstFlight(t *testing.T) {
	d := newFakeDialer()
	d.gate = make(chan struct{})
	p := newTestPool(t, d, PoolConfig{})
	// WireGuard's handshake arrives while the first lane's TLS handshake is
	// still running.
	time.Sleep(20 * time.Millisecond)
	p.Send(wgInit())
	d.gate <- struct{}{}
	l1 := d.next(t)
	if l1.req.Reason != "first" || l1.req.Join {
		t.Fatalf("first request = %+v", l1.req)
	}
	if !bytes.Equal(l1.first, wgInit()) {
		t.Fatal("the first WireGuard packet missed the first flight")
	}
	if l1.sentCount() != 0 {
		t.Fatal("first packet sent twice")
	}

	// After WELCOME a second lane opens straight away and joins the session.
	l1.doWelcome(7)
	if err := p.WaitSession(context.Background()); err != nil {
		t.Fatal(err)
	}
	d.gate <- struct{}{}
	l2 := d.next(t)
	if !l2.req.Join || l2.req.SessionID[0] != 7 {
		t.Fatalf("second lane request = %+v", l2.req)
	}
	l2.doWelcome(7)
	d.none(t, 100*time.Millisecond) // two lanes is the base

	for range 10 {
		p.Send(make([]byte, 1000))
	}
	if l1.sentCount()+l2.sentCount() != 10 {
		t.Fatalf("sent %d+%d", l1.sentCount(), l2.sentCount())
	}
}

func TestPoolReceives(t *testing.T) {
	d := newFakeDialer()
	d.welcome = 1
	got := make(chan []byte, 1)
	newTestPool(t, d, PoolConfig{Receive: func(pkt []byte) { got <- append([]byte(nil), pkt...) }})
	l := d.next(t)
	l.req.Handler.Data(nil, []byte("hello"))
	if b := <-got; string(b) != "hello" {
		t.Fatalf("received %q", b)
	}
}

func TestPoolDoesNotWaitForWhatTheNodeDropped(t *testing.T) {
	d := newFakeDialer()
	d.welcome = 1
	got := make(chan uint64, 8)
	p := newTestPool(t, d, PoolConfig{Receive: func(pkt []byte) {
		_, ctr, _ := transportHeader(pkt)
		got <- ctr
	}})
	l1, l2 := d.next(t), d.next(t)
	// Counter 0 arrives on one lane. The node dropped 1 and says so on the
	// lane that carries 2, which is handed on without waiting for the
	// first lane to show that it has passed 1.
	l1.req.Handler.Data(nil, wgData(3, 0, 1400))
	l2.req.Handler.Lost(nil, wire.Lost{Index: 3, Counter: 1, Count: 1})
	l2.req.Handler.Data(nil, wgData(3, 2, 1400))
	for _, want := range []uint64{0, 2} {
		select {
		case ctr := <-got:
			if ctr != want {
				t.Fatalf("received counter %d, want %d", ctr, want)
			}
		case <-time.After(HoldBase / 2):
			t.Fatalf("counter %d was held back for a packet the node said it dropped", want)
		}
	}
	if st := p.Stats().Resequencer; st.Lost != 1 || st.Skipped != 0 {
		t.Fatalf("stats %+v", st)
	}
}

func TestPoolGivesEveryLaneTheSessionsSendLimit(t *testing.T) {
	d := newFakeDialer()
	d.welcome = 1
	p := newTestPool(t, d, PoolConfig{})
	l1, l2 := d.next(t), d.next(t)
	if l1.req.Limiter != lane.Limiter(&p.limit) || l2.req.Limiter != lane.Limiter(&p.limit) {
		t.Fatalf("lanes were given limiters %v and %v, want the session's", l1.req.Limiter, l2.req.Limiter)
	}
	if st := p.Stats().Limit; st.Rate != 0 || st.On != 0 {
		t.Fatalf("a new session has a send limit: %+v", st)
	}
}

// offered waits until the lanes have been told to offer want each.
func offered(t *testing.T, want int64, lanes ...*fakeLane) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for _, l := range lanes {
		for l.window.Load() != want {
			if time.Now().After(deadline) {
				t.Fatalf("a lane offers %d bytes, want %d", l.window.Load(), want)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
}

// Told how fast its line is, a pool's lanes share the window that rate and a short queue fill, however
// many there are, and each asks the node to stand its own send limit down.
func TestPoolSharesOneReceiveWindow(t *testing.T) {
	const rate = 30e6
	total := int64(rate * (10*time.Millisecond + limitQueue).Seconds()) // a fake lane's round trip is 10 ms
	d := newFakeDialer()
	d.welcome = 1
	p := newTestPool(t, d, PoolConfig{ReceiveRate: rate, BaseLanes: 3})
	l1, l2, l3 := d.next(t), d.next(t), d.next(t)
	offered(t, total/3, l1, l2, l3)
	for _, l := range []*fakeLane{l1, l2, l3} {
		if !l.req.Capped {
			t.Fatal("a lane leaves the node's send limit in force")
		}
	}
	// What a lane that is gone offered goes to the others and to the one that replaces it.
	l2.end(errors.New("reset"))
	offered(t, total/3, l1, l3, d.next(t))
	if n := p.Stats().Lanes; n != 3 {
		t.Fatalf("%d lanes, want 3", n)
	}
}

// eventually waits for what is to happen.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("waited 10 s: %s", what)
		}
	}
}

// windowPool is a pool that knows its line, for a test that plays downloads to its receive windows.
type windowPool struct {
	*Pool
	t *testing.T
	d *fakeDialer
}

const windowPoolRate = 30e6

func newWindowPool(t *testing.T, lanes int, churn Churn) (p *windowPool, up []*fakeLane) {
	d := newFakeDialer()
	d.welcome = 1
	p = &windowPool{newTestPool(t, d, PoolConfig{ReceiveRate: windowPoolRate, BaseLanes: lanes, Churn: churn}), t, d}
	for range lanes {
		up = append(up, d.next(t))
	}
	offered(t, p.fitted(lanes), up...)
	return p, up
}

// fitted is what each of so many lanes offers with fitted windows. A fake lane's round trip is 10 ms.
func (p *windowPool) fitted(lanes int) int64 {
	return int64(windowPoolRate*(10*time.Millisecond+limitQueue).Seconds()) / int64(lanes)
}

// do runs f in the pool.
func (p *windowPool) do(f func()) {
	done := make(chan struct{})
	p.post(func() { f(); close(done) })
	<-done
}

// download goes through secs of one that gets part of the line, and returns whether the windows are fitted then. The
// pool's own looks are over from the first on: its clock is behind.
func (p *windowPool) download(secs int, part float64, lanes ...*fakeLane) (fitted bool) {
	p.do(func() {
		now := p.looked
		for range 10 * secs {
			for _, l := range lanes {
				l.carry(uint64(part * windowPoolRate * windowRetry.Seconds() / float64(len(lanes))))
			}
			now = now.Add(windowRetry)
			p.fitWindows(now)
		}
		fitted = p.windows.on
	})
	return fitted
}

// replaced takes the lanes that take over from old, and waits until those are gone.
func (p *windowPool) replaced(old ...*fakeLane) (up []*fakeLane) {
	p.t.Helper()
	for range old {
		l := p.d.next(p.t)
		if l.req.Reason != "churn" {
			p.t.Fatalf("lane dialed for %q, want churn", l.req.Reason)
		}
		up = append(up, l)
	}
	for _, l := range old {
		eventually(p.t, "the old lanes retire", l.wasRetired)
	}
	return up
}

// Fitted windows cost a session its place beside somebody else's download. Opening them doesn't bring that back, so
// the lanes are replaced too, each once.
func TestPoolOpensItsReceiveWindowsBesideADownload(t *testing.T) {
	p, old := newWindowPool(t, 2, Churn{Overlap: 20 * time.Millisecond})
	if !p.download(60, 0.85, old...) {
		t.Fatal("windows opened in a download that has the line to itself")
	}
	if p.download(10, 0.5, old...) {
		t.Fatal("windows still fitted in a download that gets half the line")
	}
	offered(t, math.MaxInt, old...)
	up := p.replaced(old...)
	offered(t, math.MaxInt, up...)
	if p.download(20, 0.75, up...) {
		t.Fatal("windows fitted again although the session got more without")
	}
	p.do(func() {
		if !p.windows.costs || p.windows.held != 0 {
			t.Errorf("the try showed nothing: %+v", p.windows)
		}
		for st := range p.lanes {
			if st.stale {
				t.Error("a new lane is to be replaced as well")
			}
		}
	})
	select {
	case l := <-p.d.lanes:
		t.Fatalf("one more lane dialed for %q", l.req.Reason)
	case <-time.After(300 * time.Millisecond):
	}
}

// Twice the lanes get more beside others, or where each is capped. That says nothing about the windows, so what the
// session gets doesn't count until the old ones are gone. They go soon, even if they still carry something.
func TestPoolDoesNotCountReplacedLanes(t *testing.T) {
	p, old := newWindowPool(t, 1, Churn{Overlap: time.Minute, MaxOverlap: time.Hour})
	if p.download(10, 0.5, old...) {
		t.Fatal("windows still fitted in a download that gets half the line")
	}
	up := p.d.next(t)
	offered(t, math.MaxInt, up)
	p.download(20, 0.75, old[0], up)
	p.do(func() {
		if p.windows.held == 0 {
			t.Errorf("the try was judged with the old lane: %+v", p.windows)
		}
		for st := range p.lanes {
			st.handoverAt = time.Now().Add(time.Second/2 - windowOverlap)
		}
	})
	if old[0].wasRetired() {
		t.Fatal("the old lane was retired before windowOverlap")
	}
	eventually(t, "the old lane retires", old[0].wasRetired)
	if p.download(15, 0.5, up) != true {
		t.Fatal("windows open although the session got no more without the old lane")
	}
}

// Where windows can't be set, or are as large as they get, there is nothing to try, and no reason for new lanes.
func TestPoolTriesNoWindowsThatMakeNoDifference(t *testing.T) {
	for name, unfit := range map[string]bool{"can't be set": true, "at the maximum": false} {
		t.Run(name, func(t *testing.T) { // each with its own pool, closed before the next one starts
			rate := windowPoolRate
			if !unfit {
				rate = 5 * lane.MaxReceiveWindow / (10*time.Millisecond + limitQueue).Seconds()
			}
			d := newFakeDialer()
			d.welcome = 1
			p := &windowPool{newTestPool(t, d, PoolConfig{ReceiveRate: rate, BaseLanes: 1}), t, d}
			l := d.next(t)
			l.unfit.Store(unfit)
			eventually(t, "the pool finds out", func() (known bool) {
				p.do(func() { known = !p.looked.IsZero() && !p.fits })
				return known
			})
			p.download(60, 0.5*rate/windowPoolRate, l)
			p.do(func() {
				if p.windows.holds != 0 {
					t.Errorf("windows tried to no purpose: %+v", p.windows)
				}
			})
		})
	}
}

// Beside enough others in a long queue a session with fitted windows gets a few Mbit/s, and that is a transfer too.
// Without the queue it is a stream, which wants no more. While a window is still coming down the queue is the
// session's own.
func TestPoolOpensTheReceiveWindowOfASlowTransfer(t *testing.T) {
	p, up := newWindowPool(t, 1, Churn{})
	if !p.download(20, 0.05, up...) {
		t.Fatal("windows opened for a stream")
	}
	up[0].queue.Store(int64(120 * time.Millisecond))
	up[0].coming.Store(true)
	if !p.download(20, 0.05, up...) {
		t.Fatal("windows opened for a queue of the session's own")
	}
	up[0].coming.Store(false)
	if p.download(3, 0.05, up...) {
		t.Fatal("windows still fitted in a long queue")
	}
}

// A try and the throttle's probe both add lanes and see what comes of it. The one must not take the other's gain for
// its own.
func TestPoolEndsAProbeWhenItsWindowsOpen(t *testing.T) {
	p, up := newWindowPool(t, 1, Churn{})
	p.do(func() { p.thr.probing, p.thr.extra = true, 1 })
	if p.download(10, 0.5, up...) {
		t.Fatal("windows still fitted in a download that gets half the line")
	}
	p.do(func() {
		if p.thr.probing || p.thr.extra != 0 || !p.thr.nextProbe.After(time.Now()) {
			t.Errorf("the probe goes on: %+v", p.thr)
		}
		// The new lanes are uneven at first. That is no reason to close one while the try goes on, or the session is
		// measured with fewer lanes than before, and none to open one.
		p.thr.extra, p.thr.nextProbe = 1, time.Time{}
		p.lastSample = time.Now()
		for range 10 {
			for st := range p.lanes {
				st.l.(*fakeLane).carry(1 << 20)
			}
			if extra := p.sampleThrottle(p.lastSample.Add(sampleEvery), 1); extra != 1 || p.thr.probing {
				t.Errorf("%d extra lanes during a try, probing %v", extra, p.thr.probing)
			}
		}
	})
}

// The queue of the session's own upload is long, and little comes back. No window has to do with that.
func TestPoolOpensNoWindowsForAnUpload(t *testing.T) {
	p, up := newWindowPool(t, 1, Churn{})
	up[0].queue.Store(int64(120 * time.Millisecond))
	up[0].sends.Store(true)
	if !p.download(20, 0.05, up...) {
		t.Fatal("windows opened for an upload")
	}
	up[0].sends.Store(false)
	if p.download(10, 0.05, up...) {
		t.Fatal("windows still fitted in a long queue")
	}
}

// A try that is over, or a new network, leaves nothing behind: no lane that is still to be replaced for it.
func TestPoolDropsATryThatIsOver(t *testing.T) {
	p, _ := newWindowPool(t, 1, Churn{})
	begin := func() {
		p.windows.turn(false)
		p.windows.held, p.windows.began = 1, time.Now()
	}
	p.do(func() {
		begin()
		for st := range p.lanes {
			st.stale = true
		}
		p.fitWindows(p.windows.began.Add(windowTry + time.Second))
		for st := range p.lanes {
			if !p.windows.on || st.stale {
				t.Errorf("windows fitted %v, a lane to be replaced %v", p.windows.on, st.stale)
			}
		}
		begin()
		p.queue.nearest, p.queue.until = time.Millisecond, time.Now().Add(time.Hour)
	})
	p.NetworkChanged()
	p.do(func() {
		if !p.windows.on || p.queue.deep(time.Now()) {
			t.Error("the try, or the queue, goes on on another network")
		}
	})
}

func TestPoolLeavesTheReceiveWindowAloneWithoutARate(t *testing.T) {
	d := newFakeDialer()
	d.welcome = 1
	newTestPool(t, d, PoolConfig{})
	l := d.next(t)
	time.Sleep(100 * time.Millisecond)
	if n := l.window.Load(); n != 0 || l.req.Capped {
		t.Fatalf("a lane was told to offer %d bytes (capped %v)", n, l.req.Capped)
	}
}

// How many lanes a busy tunnel runs is configurable, because it is the
// strongest thing a passive observer has: a browser holds one connection
// open to an origin. Throttle detection still grows the pool from whatever
// the base is.
func TestPoolRunsTheBaseLaneCountItIsGiven(t *testing.T) {
	for _, base := range []int{1, 2, 3} {
		t.Run(fmt.Sprint(base), func(t *testing.T) {
			d := newFakeDialer()
			d.welcome = 1
			p := newTestPool(t, d, PoolConfig{BaseLanes: base})
			for range base {
				d.next(t) // the pool dials exactly this many
			}
			// Give it long enough to dial another if it wanted to.
			time.Sleep(100 * time.Millisecond)
			if n := p.Stats().Lanes + p.Stats().Dialing; n != base {
				t.Fatalf("%d lanes for a base of %d", n, base)
			}
			select {
			case l := <-d.lanes:
				t.Fatalf("the pool dialed another lane: %v", l)
			default:
			}
		})
	}
}

func TestPoolRunsTwoLanesInGamingModeWhateverTheBase(t *testing.T) {
	d := newFakeDialer()
	d.welcome = 1
	p := newTestPool(t, d, PoolConfig{BaseLanes: 1, Redundant: true})
	d.next(t)
	d.next(t) // the second lane gaming mode's copies ride
	time.Sleep(100 * time.Millisecond)
	if n := p.Stats().Lanes + p.Stats().Dialing; n != 2 {
		t.Fatalf("%d lanes in gaming mode with a base of 1, want 2", n)
	}
}

func TestPoolBaseLaneCountDefaults(t *testing.T) {
	d := newFakeDialer()
	d.welcome = 1
	p := newTestPool(t, d, PoolConfig{})
	for range DefaultBaseLanes {
		d.next(t)
	}
	time.Sleep(100 * time.Millisecond)
	if n := p.Stats().Lanes + p.Stats().Dialing; n != DefaultBaseLanes {
		t.Fatalf("%d lanes by default, want %d", n, DefaultBaseLanes)
	}
}

// A node that is hostile or wrong can put anything in WELCOME. The wire
// format allows 255 lanes and an 18-hour resume window, and the client
// takes neither at face value.
func TestPoolClampsWhatWelcomeAsks(t *testing.T) {
	for _, tc := range []struct {
		in, want wire.Welcome
	}{
		{wire.Welcome{MaxLanes: 255, ResumeWindow: 18 * time.Hour},
			wire.Welcome{MaxLanes: maxLanes, ResumeWindow: maxResumeWindow}},
		{wire.Welcome{MaxLanes: 0, ResumeWindow: -time.Second},
			wire.Welcome{MaxLanes: 1, ResumeWindow: 0}},
		// What a node really sends is kept as it is.
		{wire.Welcome{MaxLanes: 6, ResumeWindow: time.Minute},
			wire.Welcome{MaxLanes: 6, ResumeWindow: time.Minute}},
		{wire.Welcome{MaxLanes: 3, ResumeWindow: 60 * time.Second},
			wire.Welcome{MaxLanes: 3, ResumeWindow: 60 * time.Second}},
	} {
		if got := clampWelcome(tc.in); got.MaxLanes != tc.want.MaxLanes || got.ResumeWindow != tc.want.ResumeWindow {
			t.Errorf("clampWelcome(max %d, window %v) = max %d, window %v; want max %d, window %v",
				tc.in.MaxLanes, tc.in.ResumeWindow, got.MaxLanes, got.ResumeWindow, tc.want.MaxLanes, tc.want.ResumeWindow)
		}
	}
	// And the pool opens no more lanes than the clamp allows.
	d := newFakeDialer()
	p := newTestPool(t, d, PoolConfig{})
	l := d.next(t)
	l.mu.Lock()
	l.welcome = wire.Welcome{MaxLanes: 255, ResumeWindow: 18 * time.Hour}
	l.welcome.SessionID[0] = 1
	l.mu.Unlock()
	l.welcomedOnce.Do(func() { close(l.welcomed) })
	time.Sleep(100 * time.Millisecond)
	if n := p.Stats().Lanes + p.Stats().Dialing; n > maxLanes {
		t.Fatalf("%d lanes for a node that asked for 255", n)
	}
}

func TestPoolChurnReplacesBeforeRetiring(t *testing.T) {
	d := newFakeDialer()
	d.welcome = 1
	p := newTestPool(t, d, PoolConfig{Churn: Churn{
		LifetimeMedian: 300 * time.Millisecond, LifetimeMin: 300 * time.Millisecond, LifetimeMax: 300 * time.Millisecond,
		Lead: 100 * time.Millisecond, Overlap: 50 * time.Millisecond,
	}})
	keepBusy := make(chan struct{})
	defer close(keepBusy)
	go func() {
		for {
			select {
			case <-keepBusy:
				return
			case <-time.After(20 * time.Millisecond):
				p.Send(make([]byte, 100))
			}
		}
	}()
	l1, l2 := d.next(t), d.next(t)
	start := time.Now()
	r := d.next(t)
	if r.req.Reason != "churn" || !r.req.Join {
		t.Fatalf("replacement request = %+v", r.req)
	}
	if el := time.Since(start); el < 100*time.Millisecond {
		t.Fatalf("replacement after %v, too early", el)
	}
	// It was welcomed at once, so exactly one of the old lanes retires.
	deadline := time.Now().Add(2 * time.Second)
	for !l1.wasRetired() && !l2.wasRetired() {
		if time.Now().After(deadline) {
			t.Fatal("old lane never retired after its replacement came up")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if l1.wasRetired() && l2.wasRetired() && time.Since(start) < 150*time.Millisecond {
		t.Fatal("both lanes retired at once")
	}
}

func TestPoolPrefersTheNewestLane(t *testing.T) {
	d := newFakeDialer()
	d.welcome = 1
	p := newTestPool(t, d, PoolConfig{})
	p.Send(wgInit())
	l1, l2 := d.next(t), d.next(t)
	deadline := time.Now().Add(2 * time.Second)
	for p.sched.Len() < 2 {
		if time.Now().After(deadline) {
			t.Fatal("the second lane never joined the scheduler")
		}
		time.Sleep(time.Millisecond)
	}
	// Both lanes report the same delivery estimate, so the scheduler's
	// order of preference decides: the newest lane takes the traffic.
	before1, before2 := l1.sentCount(), l2.sentCount()
	for range 10 {
		p.Send(make([]byte, 500))
	}
	if got1, got2 := l1.sentCount()-before1, l2.sentCount()-before2; got1 != 0 || got2 != 10 {
		t.Fatalf("older lane took %d packets and the newest %d, want 0 and 10", got1, got2)
	}
}

// busyChurn replaces lanes after 200 ms and keeps the tunnel active, with
// the server sending on the first two lanes until the returned stop is
// called.
func busyChurn(t *testing.T, maxOverlap time.Duration) (l1, l2 *fakeLane, stop func()) {
	d := newFakeDialer()
	d.welcome = 1
	p := newTestPool(t, d, PoolConfig{Churn: Churn{
		LifetimeMedian: 200 * time.Millisecond, LifetimeMin: 200 * time.Millisecond, LifetimeMax: 200 * time.Millisecond,
		Lead: 50 * time.Millisecond, Overlap: 40 * time.Millisecond, MaxOverlap: maxOverlap,
	}})
	l1, l2 = d.next(t), d.next(t)
	done := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-done:
		default:
			close(done)
		}
	})
	busy := make(chan struct{})
	go func() {
		carrying := true
		for {
			select {
			case <-done:
				return
			case <-busy:
				carrying, busy = false, nil
			case <-time.After(5 * time.Millisecond):
				p.Send(make([]byte, 100)) // goes to the newest lane
				if carrying {
					l1.carry(1000)
					l2.carry(1000)
				}
			}
		}
	}()
	go func() { // take the replacements as they are dialed
		for {
			select {
			case <-done:
				return
			case <-d.lanes:
			}
		}
	}()
	return l1, l2, func() { close(busy) }
}

func TestPoolKeepsAnOldLaneWhileItStillCarriesTraffic(t *testing.T) {
	l1, l2, stop := busyChurn(t, time.Minute)
	// Well past the lifetime and several overlaps: the replacements are
	// up, but the old lanes are still carrying the server's traffic, so
	// retiring them would leave the tunnel short.
	time.Sleep(500 * time.Millisecond)
	if l1.wasRetired() || l2.wasRetired() {
		t.Fatal("a lane retired while it was still carrying traffic")
	}
	// The traffic moves off them: they go.
	stop()
	deadline := time.Now().Add(2 * time.Second)
	for !l1.wasRetired() || !l2.wasRetired() {
		if time.Now().After(deadline) {
			t.Fatalf("old lanes not retired once quiet: %v %v", l1.wasRetired(), l2.wasRetired())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestPoolRetiresABusyOldLaneAfterMaxOverlap(t *testing.T) {
	l1, l2, _ := busyChurn(t, 150*time.Millisecond)
	deadline := time.Now().Add(3 * time.Second)
	for !l1.wasRetired() || !l2.wasRetired() {
		if time.Now().After(deadline) {
			t.Fatalf("busy old lanes never retired: %v %v", l1.wasRetired(), l2.wasRetired())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestPoolChurnWaitsForReplacementWelcome(t *testing.T) {
	d := newFakeDialer()
	d.welcome = 1
	p := newTestPool(t, d, PoolConfig{Churn: Churn{
		LifetimeMedian: 200 * time.Millisecond, LifetimeMin: 200 * time.Millisecond, LifetimeMax: 200 * time.Millisecond,
		Lead: 50 * time.Millisecond, Overlap: 50 * time.Millisecond,
	}})
	go func() {
		for range 100 {
			p.Send(make([]byte, 100))
			time.Sleep(10 * time.Millisecond)
		}
	}()
	l1, l2 := d.next(t), d.next(t)
	d.setWelcome(0) // replacements stay unwelcomed for now
	r := d.next(t)
	time.Sleep(100 * time.Millisecond)
	if l1.wasRetired() || l2.wasRetired() {
		t.Fatal("a lane retired before its replacement logged in")
	}
	r.doWelcome(1)
	deadline := time.Now().Add(2 * time.Second)
	for !l1.wasRetired() && !l2.wasRetired() {
		if time.Now().After(deadline) {
			t.Fatal("old lane not retired after WELCOME")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func idleProfiles(t *testing.T) *shape.Set {
	return testProfiles(t, func(p *shape.Profile) {
		p.IdleAfter = shape.Duration(100 * time.Millisecond)
		p.IdleClose = shape.DurationRange{Min: shape.Duration(150 * time.Millisecond), Max: shape.Duration(150 * time.Millisecond)}
		p.IdleReopen = shape.DurationRange{Min: shape.Duration(200 * time.Millisecond), Max: shape.Duration(200 * time.Millisecond)}
	})
}

func TestPoolIdleShrinksClosesAndReopens(t *testing.T) {
	d := newFakeDialer()
	d.welcome = 3
	p := newTestPool(t, d, PoolConfig{Profiles: idleProfiles(t)})
	l1, l2 := d.next(t), d.next(t)

	// Idle: one lane goes, then the last one.
	waitRetired := func(n int) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for {
			c := 0
			for _, l := range []*fakeLane{l1, l2} {
				if l.wasRetired() {
					c++
				}
			}
			if c >= n {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%d lanes retired, want %d", c, n)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	waitRetired(1)
	waitRetired(2)
	closedAt := time.Now()
	d.none(t, 50*time.Millisecond)

	// A keepalive with no lane open is held, then carried by a fresh lane
	// once the reopen pause since the last lane closed has passed.
	p.Send(keepalive())
	r := d.next(t)
	if r.req.Reason != "reopen" || !r.req.Join {
		t.Fatalf("reopen request = %+v", r.req)
	}
	if el := time.Since(closedAt); el < 180*time.Millisecond {
		t.Fatalf("keepalive reopened a lane %v after the last one closed, want the 200ms pause", el)
	}
	deadline := time.Now().Add(time.Second)
	for r.sentCount() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("held keepalive never sent")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestPoolRealTrafficReopensAtOnce(t *testing.T) {
	d := newFakeDialer()
	d.welcome = 3
	p := newTestPool(t, d, PoolConfig{Profiles: idleProfiles(t)})
	l1, l2 := d.next(t), d.next(t)
	deadline := time.Now().Add(3 * time.Second)
	for !(l1.wasRetired() && l2.wasRetired()) {
		if time.Now().After(deadline) {
			t.Fatal("pool never went dormant")
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	start := time.Now()
	p.Send(wgInit())
	r := d.next(t)
	if el := time.Since(start); el > 100*time.Millisecond {
		t.Fatalf("real traffic waited %v for a lane", el)
	}
	if !r.req.Join || !bytes.Equal(r.first, wgInit()) {
		t.Fatalf("reconnect request = %+v first=%d bytes", r.req, len(r.first))
	}
}

func TestPoolReconnectsAfterNetworkChange(t *testing.T) {
	d := newFakeDialer()
	d.welcome = 9
	p := newTestPool(t, d, PoolConfig{})
	l1, l2 := d.next(t), d.next(t)
	// Every lane dies at once, as when a phone switches networks.
	l1.end(errors.New("reset"))
	l2.end(errors.New("reset"))
	p.Send(wgInit())
	r := d.next(t)
	if !r.req.Join || r.req.SessionID[0] != 9 {
		t.Fatalf("rejoin request = %+v", r.req)
	}
}

// A lane whose path has died silently says nothing for 15 s; once it is suspect, which takes
// a second or so, a lane opens in its place while it is still open.
func TestPoolReplacesASuspectLaneAtOnce(t *testing.T) {
	d := newFakeDialer()
	d.welcome = 9
	p := newTestPool(t, d, PoolConfig{})
	l1, _ := d.next(t), d.next(t)
	p.Send(make([]byte, 100))
	l1.suspect.Store(true)
	r := d.next(t)
	if !r.req.Join || r.req.SessionID[0] != 9 {
		t.Fatalf("request = %+v, want a lane joining the session", r.req)
	}
	if l1.isDone() {
		t.Fatal("the suspect lane was closed rather than left to recover or time out")
	}
}

// A dial whose SYN vanished takes its whole timeout to fail; the pool doesn't wait that out.
func TestPoolDialsAgainBesideADialThatHangs(t *testing.T) {
	old := dialStallMin
	dialStallMin = 100 * time.Millisecond
	t.Cleanup(func() { dialStallMin = old })
	d := newFakeDialer()
	d.welcome = 1
	d.hang = 1
	start := time.Now()
	newTestPool(t, d, PoolConfig{})
	d.next(t)
	if took := time.Since(start); took > time.Second {
		t.Fatalf("the first lane came %v after a dial that hung", took)
	}
}

// When the device changes network the pool opens lanes there at once, joining the session, and lets
// the old ones go once those are up, rather than waiting for the old ones to fail.
func TestPoolMovesToANewNetworkAtOnce(t *testing.T) {
	d := newFakeDialer()
	d.welcome = 9
	p := newTestPool(t, d, PoolConfig{})
	l1, l2 := d.next(t), d.next(t)
	p.Send(make([]byte, 100))
	p.NetworkChanged()
	for range 2 {
		if r := d.next(t); !r.req.Join || r.req.SessionID[0] != 9 {
			t.Fatalf("request = %+v, want a lane joining the session", r.req)
		}
	}
	for deadline := time.Now().Add(2 * time.Second); !(l1.wasRetired() && l2.wasRetired()); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the lanes of the network the device left were kept")
		}
	}
}

func TestPoolDialsAtOnceOnANewNetworkWhileBackingOff(t *testing.T) {
	d := newFakeDialer()
	d.welcome = 9
	p := newTestPool(t, d, PoolConfig{})
	l1, l2 := d.next(t), d.next(t)
	p.post(func() { p.backoff, p.nextDial = 30*time.Second, time.Now().Add(30*time.Second) })
	l1.end(errors.New("reset"))
	l2.end(errors.New("reset"))
	p.Send(wgInit())
	start := time.Now()
	p.NetworkChanged()
	d.next(t)
	if took := time.Since(start); took > time.Second {
		t.Fatalf("the first lane on the new network waited %v for a backoff the old one earned", took)
	}
}

// Two dials whose SYNs went out on the old network hang for their whole timeout. They are given up
// and stop counting, so a lane opens on the new network at once, with the packet they were to carry.
func TestPoolDialsAtOnceOnANewNetworkBesideDialsThatHang(t *testing.T) {
	old := dialStallMin
	dialStallMin = 50 * time.Millisecond
	t.Cleanup(func() { dialStallMin = old })
	d := newFakeDialer()
	d.welcome = 9
	p := newTestPool(t, d, PoolConfig{})
	l1, l2 := d.next(t), d.next(t)
	d.mu.Lock()
	d.hang = maxDialing
	d.mu.Unlock()
	wait := func(what string, ok func(PoolStats) bool) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); !ok(p.Stats()); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("the pool never had %s", what)
			}
		}
	}
	l1.end(errors.New("reset"))
	l2.end(errors.New("reset"))
	wait("no lane left", func(s PoolStats) bool { return s.Lanes == 0 })
	p.post(func() { p.backoff, p.nextDial = 0, time.Time{} })
	p.Send(wgInit())
	wait("two dials hanging", func(s PoolStats) bool { return s.Dialing == maxDialing })
	start := time.Now()
	p.NetworkChanged()
	l := d.next(t)
	if took := time.Since(start); took > time.Second {
		t.Fatalf("the first lane on the new network waited %v for dials begun on the old one", took)
	}
	lanes := []*fakeLane{l}
	carried := func() bool {
		return slices.ContainsFunc(lanes, func(l *fakeLane) bool { return len(l.first) > 0 || l.sentCount() > 0 })
	}
	for deadline := time.Now().Add(2 * time.Second); !carried(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the packet a hung dial had taken was lost")
		}
		select {
		case l := <-d.lanes:
			lanes = append(lanes, l)
		default:
		}
	}
	if n := p.Stats().Dialing; n < 0 || n > 1 {
		t.Fatalf("%d dials counted under way once the given-up ones had returned", n)
	}
}

// A dial given up at a network change earns no backoff, and nor does a lane from before it that then
// fails to log in: neither says anything about the network the device is on now.
func TestPoolKeepsNoBackoffFromDialsOfTheLastNetwork(t *testing.T) {
	d := newFakeDialer() // lanes are not welcomed, so the session's first is still logging in
	p := newTestPool(t, d, PoolConfig{})
	l1 := d.next(t)
	d.mu.Lock()
	d.hang = 1
	d.mu.Unlock()
	p.NetworkChanged() // l1 is left behind, and the dial in its place hangs
	for deadline := time.Now().Add(5 * time.Second); p.Stats().Dialing == 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no dial in place of the lane left behind")
		}
	}
	p.NetworkChanged()
	d.next(t)
	l1.end(errors.New("reset"))
	backoff := make(chan time.Duration, 1)
	for deadline := time.Now().Add(200 * time.Millisecond); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		p.post(func() { backoff <- p.backoff })
		if b := <-backoff; b != 0 {
			t.Fatalf("the last network's failures earned a backoff of %v", b)
		}
	}
}

func TestPoolBacksOffOnFailures(t *testing.T) {
	d := newFakeDialer()
	d.fail = 3
	d.welcome = 1
	start := time.Now()
	p := newTestPool(t, d, PoolConfig{})
	p.Send(wgInit())
	l := d.next(t)
	// Three failures: 0.5 + 1 + 2 s of backoff, plus jitter.
	if el := time.Since(start); el < 3*time.Second {
		t.Fatalf("succeeded after %v; backoff too short", el)
	}
	if !bytes.Equal(l.first, wgInit()) {
		t.Fatal("first packet lost across failed dials")
	}
}

func TestPoolRedialsQuicklyWhileTheNodeRestarts(t *testing.T) {
	old := shutdownRedial
	shutdownRedial = 50 * time.Millisecond
	t.Cleanup(func() { shutdownRedial = old })
	d := newFakeDialer()
	d.welcome = 1
	p := newTestPool(t, d, PoolConfig{})
	l1, _ := d.next(t), d.next(t)
	d.mu.Lock()
	d.fail, d.welcome = 6, 2
	d.mu.Unlock()
	start := time.Now()
	l1.req.Handler.Close(nil, wire.CloseShutdown)
	p.Send(wgInit())
	l := d.next(t)
	// Backing off, six failures would have taken 0.5 + 1 + 2 + 4 + 8 + 16 s.
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("back after %v; the restart did not shorten the redial", el)
	}
	if l.req.Join {
		t.Fatalf("request = %+v, want a new session on the restarted node", l.req)
	}
}

func TestPoolAdoptsReplacementSession(t *testing.T) {
	d := newFakeDialer()
	d.welcome = 1
	p := newTestPool(t, d, PoolConfig{})
	l1, l2 := d.next(t), d.next(t)
	// The server lost session 1; the next lane comes back in session 2.
	d.setWelcome(2)
	l2.end(errors.New("reset"))
	p.Send(make([]byte, 100))
	l3 := d.next(t)
	if !l3.req.Join || l3.req.SessionID[0] != 1 {
		t.Fatalf("request = %+v", l3.req)
	}
	deadline := time.Now().Add(2 * time.Second)
	for !l1.wasRetired() {
		if time.Now().After(deadline) {
			t.Fatal("lane in the dead session was not retired")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if st := p.Stats(); st.Session[0] != 2 {
		t.Fatalf("pool session = %x", st.Session)
	}
}

func TestPoolCredentialCloseIsFatal(t *testing.T) {
	d := newFakeDialer()
	d.welcome = 1
	p := newTestPool(t, d, PoolConfig{})
	l := d.next(t)
	l.req.Handler.Close(nil, wire.CloseCredential)
	select {
	case <-p.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("pool kept running after the credential was rejected")
	}
	if !errors.Is(p.Err(), ErrCredentialRejected) {
		t.Fatalf("err = %v", p.Err())
	}
	if err := p.WaitSession(context.Background()); !errors.Is(err, ErrCredentialRejected) {
		t.Fatalf("WaitSession = %v, want the credential error", err)
	}
}

func TestPoolCloseSendsClose(t *testing.T) {
	d := newFakeDialer()
	d.welcome = 1
	p := newTestPool(t, d, PoolConfig{})
	l1, l2 := d.next(t), d.next(t)
	time.Sleep(20 * time.Millisecond)
	p.Close()
	n := 0
	for _, l := range []*fakeLane{l1, l2} {
		l.mu.Lock()
		if l.closeReason != nil && *l.closeReason == wire.CloseNormal {
			n++
		}
		l.mu.Unlock()
		if !l.isDone() {
			t.Fatal("lane left open after Close")
		}
	}
	if n != 1 {
		t.Fatalf("CLOSE sent on %d lanes, want 1", n)
	}
}

func TestPoolWaitSessionTimesOut(t *testing.T) {
	d := newFakeDialer() // lanes are never welcomed
	p := newTestPool(t, d, PoolConfig{})
	d.next(t)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := p.WaitSession(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
}
