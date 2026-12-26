package tectonic

import (
	"context"
	crand "crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/pangeavpn/tectonic/lane"
	"github.com/pangeavpn/tectonic/sched"
	"github.com/pangeavpn/tectonic/shape"
	"github.com/pangeavpn/tectonic/wire"
)

const (
	// directFailLimit consecutive direct failures switch new lanes to the
	// CDN carrier.
	directFailLimit = 3
	// directRetry is how often a session on the CDN tries a direct lane
	// again.
	directRetry = 5 * time.Minute
	// modeFailLimit consecutive login failures with a remembered SNI mode
	// make the client forget it and work the mode out again, Own first.
	modeFailLimit = 2
)

// A network that drops ECH would take the CDN lanes with it, so one that fails over ECH is
// dialed again without, which names the CDN host in the clear. After echFailLimit lanes in a
// row that only got through that way, lanes on the network leave ECH out for echOffFor.
const (
	echFailLimit = 2
	echOffFor    = 30 * time.Minute
)

// When a censor blocks the cover domain, its ClientHello is reset or goes
// unanswered. Some censors then block everything between the client and
// that address and port for a while: the GFW does this for 90 to 180 s
// after a forbidden name ("residual censorship"), and a fresh match starts
// the time again. Every mode connects to the same address, so a client that
// moved on to a borrowed name at once, and then started over from Own,
// would never get through: each search sends the forbidden name again.
const (
	// ownBlockedFor is how long the cover domain stays off the list of
	// modes to try on a network where it was reset or went unanswered. A
	// censor that blocks the name sees it once, not on every retry.
	ownBlockedFor = 6 * time.Hour
	// residualWait is how long the client keeps away from the node after
	// two modes in one search failed as soon as their ClientHellos went
	// out, the sign of a block on the address: longer than the GFW's
	// longest. Lanes go by the CDN meanwhile if the profile has one.
	residualWait = 200 * time.Second
)

// How long an address of the node is left alone after a lane on it failed
// to log in. A profile may name several addresses, and one of them can be
// unreachable from where the client is: an IPv6 address on a network with
// no IPv6, or one a censor has null-routed. Without this the address with
// the fewest live lanes is always the broken one, so every lane would go
// there and fail.
const (
	addrBadMin = 30 * time.Second
	addrBadMax = 10 * time.Minute
)

// errResidualWait is returned while the client waits out a block on the
// node's address.
var errResidualWait = errors.New("tectonic: waiting out a block on the node's address")

// A certificate that fails a lane's check (lane.ErrCertificate) means
// something other than the node finished the TLS handshake: a TLS
// interceptor, such as a corporate proxy, a captive portal or a state
// certificate the device was made to trust, or the wrong server. The lane
// sent it nothing. That is not a censor's reset, so it marks neither the
// cover domain nor the node's address as blocked, and the search goes on to
// the next mode, whose pin refuses an interceptor in the same way.
//
// The CDN carrier is different: it checks the edge by name alone, which an
// interceptor the device trusts passes, and the first thing a CDN lane
// sends after the WebSocket upgrade is its login. So once a lane on a
// network has met such a certificate, new lanes there don't go by the CDN
// for interceptedFor, and each new such certificate starts the time again.
const interceptedFor = 6 * time.Hour

// How long an SNI mode may make no progress, on a network the client hasn't
// seen, before the next mode is tried alongside it (see tryModes). The wait
// starts when the mode's ClientHello goes out and starts again when its TLS
// handshake completes. Each of those two steps is one round trip, and a
// step that has had no answer for this long is taken for blackholed.
//
// Waiting too long costs time, once per network and only where the stronger
// mode is silently dropped: the wait is added to the first connection, and
// then the mode that worked is remembered. Not waiting long enough costs
// the disguise: a borrowed name goes out to an address that isn't its
// owner's, on a network where the cover name would have worked. So the wait
// errs on the long side.
const (
	// modeStallRTTs is the wait in round trips, measured by the attempt's
	// own TCP handshake: on a new network there is nothing else to go by.
	// A step that loses a packet takes its round trip and a retransmission
	// timeout, which on a connection this young is three round trips. Six
	// leaves half as much again for a path whose round trips vary.
	modeStallRTTs = 6
	// modeStallMin is the least the wait can be. The TCP handshake may have
	// been answered by a proxy much nearer than the node, as mobile
	// carriers and satellite links do, and then says little about the
	// path. Two seconds is the 1 s a TCP with no measurement waits before
	// it sends a lost packet again (RFC 6298) and another second for the
	// round trip and the work at both ends. On a 150 ms path a healthy
	// login takes about half a second, each step under 200 ms, so this is
	// ten times what a step needs there.
	modeStallMin = 2 * time.Second
	// modeStallMax is the most the wait can be, on a very slow path. Two
	// modes whose ClientHellos get no answer are then waited out in 10 s,
	// which leaves the third half of the pool's 20 s dial timeout to log
	// in.
	modeStallMax = 5 * time.Second
)

// dialer opens lanes for the pool. It picks the carrier and SNI mode, tries
// the modes in order on a network it hasn't seen, and learns from every
// lane's outcome.
type dialer struct {
	cfg       Config
	log       *slog.Logger
	node      string
	nodes     []string // node first, then Profile.Nodes
	keyID     wire.KeyID
	deviceKey [wire.KeyLen]byte
	pins      []lane.Pin
	ownPins   []lane.Pin
	profiles  *shape.Set
	sessions  utls.ClientSessionCache
	modes     ModeStore
	// stallMin and stallMax are modeStallMin and modeStallMax, here so that
	// tests can shorten them.
	stallMin, stallMax time.Duration
	// echTimeout is how long a CDN lane has over ECH before it is dialed without: short of the
	// pool's dial timeout, which the second attempt has the rest of. Tests shorten it.
	echTimeout time.Duration

	mu            sync.Mutex
	rng           *rand.Rand
	network       string
	cellular      bool
	directFails   int
	cdnFails      int
	onCDN         bool
	unlistedOK    int  // CDN lanes whose certificate was good only without Chrome's trust anchors
	provenCDN     bool // onCDN when a lane last logged in
	lastDirectTry time.Time
	modeFails     int
	// echFails counts, per network, the CDN lanes in a row that needed ECH left out, and
	// echOff is until when they leave it out.
	echFails map[string]int
	echOff   map[string]time.Time
	// ownBlocked and quiet are, per network, until when the cover domain
	// is not tried (see ownBlockedFor), and until when no direct lane is
	// (see residualWait). intercepted is until when no CDN lane is (see
	// interceptedFor).
	ownBlocked  map[string]time.Time
	quiet       map[string]time.Time
	intercepted map[string]time.Time
	learned     map[string]bool // networks whose verdicts have been read from the store
	// laneAddrs counts the live direct lanes on each of the node's
	// addresses, so the next lane goes to the one carrying the fewest.
	laneAddrs map[string]int
	// addrBad is, per address, until when it is left alone because a lane
	// on it did not log in, and addrFails how many have failed in a row.
	addrBad   map[string]time.Time
	addrFails map[string]int
	// lanes are the direct lanes that have logged in, up or lately ended, and cut is until when a mode
	// whose lanes are frozen after their login is not used, by cutVerdict and network (see cut.go).
	// uncut is until when no more modes are taken for cut there (see backToCutLocked).
	lanes []*followed
	cut   map[string]map[string]time.Time
	uncut map[string]time.Time
}

func newDialer(cfg Config) (*dialer, error) {
	p := cfg.Profile
	if p.Node == "" {
		return nil, errors.New("tectonic: profile has no node address")
	}
	withPort := func(a string) string {
		if _, _, err := net.SplitHostPort(a); err != nil {
			return net.JoinHostPort(a, "443")
		}
		return a
	}
	node := withPort(p.Node)
	nodes := []string{node}
	for _, a := range p.Nodes {
		if a = withPort(a); a != "" && !slices.Contains(nodes, a) {
			nodes = append(nodes, a)
		}
	}
	if len(p.KeyID) != wire.KeyIDLen || len(p.DeviceKey) != wire.KeyLen {
		return nil, errors.New("tectonic: profile key_id must be 20 bytes and device_key 32")
	}
	d := &dialer{
		cfg:         cfg,
		node:        node,
		nodes:       nodes,
		laneAddrs:   map[string]int{},
		addrBad:     map[string]time.Time{},
		addrFails:   map[string]int{},
		sessions:    utls.NewLRUClientSessionCache(64),
		modes:       cfg.Modes,
		stallMin:    modeStallMin,
		stallMax:    modeStallMax,
		echTimeout:  8 * time.Second,
		echFails:    map[string]int{},
		echOff:      map[string]time.Time{},
		ownBlocked:  map[string]time.Time{},
		quiet:       map[string]time.Time{},
		intercepted: map[string]time.Time{},
		learned:     map[string]bool{},
		cut:         map[string]map[string]time.Time{},
		uncut:       map[string]time.Time{},
		network:     cfg.Network,
		cellular:    cfg.Cellular,
	}
	copy(d.keyID[:], p.KeyID)
	copy(d.deviceKey[:], p.DeviceKey)
	if d.keyID.Expired(time.Now()) {
		return nil, fmt.Errorf("%w: key_id expired", ErrCredentialRejected)
	}
	for _, s := range p.Pins {
		pin, err := lane.ParsePin(s)
		if err != nil {
			return nil, err
		}
		d.pins = append(d.pins, pin)
	}
	for _, s := range p.OwnPins {
		pin, err := lane.ParsePin(s)
		if err != nil {
			return nil, err
		}
		d.ownPins = append(d.ownPins, pin)
	}
	var err error
	if d.profiles, err = shape.NewSet(p.Shaping...); err != nil {
		return nil, err
	}
	if d.modes == nil {
		d.modes = NewMemoryModeStore()
	}
	if cfg.SessionCache != nil {
		d.sessions = cfg.SessionCache
	}
	if len(d.candidates()) == 0 {
		return nil, errNoModes
	}
	switch cfg.SNIMode {
	case SNIAuto:
	case SNIOwn, SNIBorrowed, SNINone:
		if !d.allowed(cfg.SNIMode) {
			return nil, fmt.Errorf("tectonic: the profile does not allow SNI mode %v", cfg.SNIMode)
		}
	default:
		return nil, fmt.Errorf("tectonic: unknown SNI mode %d", cfg.SNIMode)
	}
	if p.CDN != nil && p.CDN.Host == "" {
		return nil, errors.New("tectonic: CDN route has no host")
	}
	d.log = cfg.Logger
	if d.log == nil {
		d.log = slog.New(slog.DiscardHandler)
	}
	var seed [32]byte
	crand.Read(seed[:])
	d.rng = rand.New(rand.NewChaCha8(seed))
	return d, nil
}

// allowed reports whether the profile has what mode needs.
func (d *dialer) allowed(m SNIMode) bool {
	switch m {
	case SNIOwn:
		return d.cfg.Profile.CoverDomain != ""
	case SNIBorrowed:
		return len(d.pins) > 0 && (d.cfg.SNI != "" || len(d.cfg.Profile.BorrowedSNI) > 0)
	case SNINone:
		// Pinned, or, with no pins, a trusted certificate for the node's
		// IP address.
		host, _, _ := net.SplitHostPort(d.node)
		return len(d.pins) > 0 || net.ParseIP(host) != nil
	}
	return false
}

// borrowedNames are the names the profile lets the client borrow, in the order
// to try them: a name the interceptor refuses costs one attempt, not the mode.
func (d *dialer) borrowedNames() []string {
	if s := strings.TrimSpace(d.cfg.SNI); s != "" {
		return []string{s}
	}
	out := make([]string, 0, len(d.cfg.Profile.BorrowedSNI))
	for _, name := range d.cfg.Profile.BorrowedSNI {
		if name = strings.TrimSpace(name); name != "" && !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out
}

// candidates are the modes to try on a new network, the best disguise
// first. Borrowed contributes one entry per name.
func (d *dialer) candidates() []Choice {
	var out []Choice
	for _, m := range []SNIMode{SNIOwn, SNIBorrowed, SNINone} {
		if !d.allowed(m) {
			continue
		}
		if m == SNIBorrowed {
			for _, name := range d.borrowedNames() {
				out = append(out, Choice{Mode: m, Name: name})
			}
			continue
		}
		out = append(out, Choice{Mode: m, Name: d.nameFor(m)})
	}
	return out
}

// candidatesOn are the modes to try on network: candidates, less Own while
// the cover domain is blocked there, unless it is all there is, and less
// those whose lanes are cut there, unless all are.
func (d *dialer) candidatesOn(network string) []Choice {
	d.mu.Lock()
	defer d.mu.Unlock()
	cands := d.unblockedLocked(network)
	if uncut := d.uncutLocked(cands, network); len(uncut) > 0 {
		return uncut
	}
	return cands
}

// unblockedLocked is candidates less Own while the cover domain is blocked
// on network, unless it is all there is. d.mu must be held.
func (d *dialer) unblockedLocked(network string) []Choice {
	cands := d.candidates()
	d.learnLocked(network)
	if time.Now().Before(d.ownBlocked[network]) && len(cands) > 1 && cands[0].Mode == SNIOwn {
		return cands[1:]
	}
	return cands
}

func (d *dialer) nameFor(m SNIMode) string {
	switch m {
	case SNIOwn:
		return d.cfg.Profile.CoverDomain
	case SNIBorrowed:
		if d.cfg.SNI != "" {
			return d.cfg.SNI
		}
		if list := d.cfg.Profile.BorrowedSNI; len(list) > 0 {
			if d.rng == nil {
				return list[0]
			}
			d.mu.Lock()
			defer d.mu.Unlock()
			return list[d.rng.IntN(len(list))]
		}
	}
	return ""
}

// setNetwork moves the dialer to network, and reports whether that is a change.
func (d *dialer) setNetwork(network string, cellular bool) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	changed := network != d.network
	if changed {
		d.modeFails = 0
		// A new network may not block what the old one did.
		d.directFails, d.onCDN, d.provenCDN = 0, false, false
	}
	d.network, d.cellular = network, cellular
	return changed
}

// networkReturned has the next lane go by the carrier the last one logged in on: the dials that
// failed while the network was away say nothing about which of the two works on it.
func (d *dialer) networkReturned() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.directFails, d.cdnFails, d.onCDN = 0, 0, d.provenCDN
}

func (d *dialer) state() (string, Choice) {
	d.mu.Lock()
	network := d.network
	useCDN, _ := d.carrierLocked(network)
	d.mu.Unlock()
	c, _ := d.choice(network)
	if useCDN {
		return lane.CDN.String(), c
	}
	return lane.Direct.String(), c
}

// carrierLocked reports whether a lane opened now would go by the CDN, and
// whether the client is waiting out a block on the node's address. It is
// what dial acts on and what Stats reports, so the two agree: during the
// wait lanes go by the CDN without the dialer having given up on direct
// ones, and a report of "direct" then would be wrong. d.mu must be held.
func (d *dialer) carrierLocked(network string) (useCDN, waiting bool) {
	d.learnLocked(network)
	now := time.Now()
	cdnOK := d.cdnOnOfferLocked(network)
	useCDN = cdnOK && d.onCDN && now.Sub(d.lastDirectTry) < directRetry
	waiting = now.Before(d.quiet[network])
	if cdnOK && (waiting || len(d.uncutLocked(d.unblockedLocked(network), network)) == 0) {
		// Direct lanes are not let through, or freeze whatever they name.
		useCDN = true
	}
	return useCDN, waiting
}

// cdnOnOfferLocked reports whether lanes may go by the CDN on network. d.mu
// must be held.
func (d *dialer) cdnOnOfferLocked(network string) bool {
	return d.cfg.Profile.CDN != nil && !time.Now().Before(d.intercepted[network])
}

// choice returns the SNI mode to use on network, and whether it is settled
// (forced, or remembered) rather than still to be found.
func (d *dialer) choice(network string) (Choice, bool) {
	if d.cfg.SNIMode != SNIAuto {
		return Choice{Mode: d.cfg.SNIMode, Name: d.nameFor(d.cfg.SNIMode)}, true
	}
	if c, ok := d.modes.Mode(network); ok && d.allowed(c.Mode) && !d.ownSinceChosen(c) && !d.stale(c) {
		if c.Mode == SNIBorrowed && d.cfg.SNI != "" {
			c.Name = d.cfg.SNI // the user's own name wins
		}
		// A name the profile no longer offers is worked out again.
		if c.Mode == SNIBorrowed && !slices.Contains(d.borrowedNames(), c.Name) {
			return Choice{}, false
		}
		// The store is shared by every node: the mode is the network's, but Own's name
		// is this node's cover domain, never the one the mode was learned on.
		if c.Mode == SNIOwn {
			c.Name = d.cfg.Profile.CoverDomain
		}
		// It may have been learned on another node, whose lanes were let through.
		if !d.usable(c, network) {
			return Choice{}, false
		}
		return c, true
	}
	return Choice{}, false
}

// usable reports whether lanes in mode c are not cut on network, or those in every other mode are too.
func (d *dialer) usable(c Choice, network string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return !d.isCutLocked(c, network, time.Now()) || len(d.uncutLocked(d.unblockedLocked(network), network)) == 0
}

// stale reports whether c, a mode weaker than Own, has been settled long
// enough that the client works the mode out again. A network that reset the
// cover domain once would otherwise keep its borrowed name for good, even
// after the censor had gone.
func (d *dialer) stale(c Choice) bool {
	if c.Mode == SNIOwn || !d.allowed(SNIOwn) {
		return false
	}
	return c.At.IsZero() || time.Since(c.At) >= WeakerModeFor
}

// ownSinceChosen reports whether c, a weaker mode than Own, was remembered
// before the profile offered its current cover domain: Own was not tried
// then, so the choice is worked out again rather than kept for good.
func (d *dialer) ownSinceChosen(c Choice) bool {
	cover := d.cfg.Profile.CoverDomain
	return c.Mode != SNIOwn && cover != "" && c.Cover != cover && d.allowed(SNIOwn)
}

// label names a candidate in logs and errors: the mode alone would not say
// which borrowed name was refused.
func (c Choice) label() string {
	if c.Mode == SNIBorrowed && c.Name != "" {
		return fmt.Sprintf("%v(%s)", c.Mode, c.Name)
	}
	return c.Mode.String()
}

// dial is the pool's DialFunc.
func (d *dialer) dial(ctx context.Context, req sched.DialRequest) (sched.PoolLane, error) {
	if d.keyID.Expired(time.Now()) {
		return nil, fmt.Errorf("%w: key_id expired", ErrCredentialRejected)
	}
	d.mu.Lock()
	network, cellular := d.network, d.cellular
	useCDN, waiting := d.carrierLocked(network)
	quietUntil := d.quiet[network]
	unlisted := d.unlistedOK >= 2
	if !useCDN && !waiting {
		d.lastDirectTry = time.Now()
	}
	d.mu.Unlock()
	if waiting && !useCDN {
		return nil, fmt.Errorf("%w (%s more)", errResidualWait, time.Until(quietUntil).Round(time.Second))
	}

	if useCDN {
		cfg := d.laneConfig(req, cellular)
		cdn := d.cfg.Profile.CDN
		cfg.Carrier = lane.CDN
		cfg.Addr = cdn.Edge
		if cfg.Addr == "" {
			cfg.Addr = net.JoinHostPort(cdn.Host, "443")
		}
		cfg.ServerName = cdn.Host
		cfg.Path = cdn.Path
		cfg.NoTrustAnchors = unlisted
		l, err := d.dialCDN(ctx, cfg, cdn.ECH, network)
		if err == nil || !abandoned(ctx) {
			d.watch(l, err, lane.CDN, Choice{}, network)
		}
		return poolLane(l, err)
	}

	c, settled := d.choice(network)
	if !settled {
		return d.tryModes(ctx, req, network, cellular)
	}
	cfg := d.laneConfig(req, cellular)
	cfg.SNIMode = lane.SNIMode(c.Mode)
	cfg.ServerName = c.Name
	addr, release := d.takeAddr()
	cfg.Addr = addr
	l, err := lane.Dial(ctx, cfg)
	if err != nil && abandoned(ctx) {
		d.giveBack(addr)
		return nil, err
	}
	d.release(l, err, release)
	d.watch(l, err, lane.Direct, c, network)
	return poolLane(l, err)
}

// dialCDN opens a CDN lane, over ECH where the route has a config for it and the network
// has not been dropping it.
func (d *dialer) dialCDN(ctx context.Context, cfg lane.DialConfig, ech []byte, network string) (*lane.Lane, error) {
	d.mu.Lock()
	if time.Now().Before(d.echOff[network]) {
		ech = nil
	}
	d.mu.Unlock()
	if len(ech) == 0 {
		return d.dialEdge(ctx, cfg)
	}
	cfg.ECHConfigList = ech
	echCtx, cancel := context.WithTimeout(ctx, d.echTimeout)
	l, err := d.dialEdge(echCtx, cfg)
	cancel()
	switch {
	case err == nil:
		d.mu.Lock()
		delete(d.echFails, network)
		d.mu.Unlock()
		return l, nil
	// A certificate that fails the check has its own meaning (see interceptedFor), and a
	// refused upgrade came through ECH: neither is helped by naming the host in the clear.
	case ctx.Err() != nil, errors.Is(err, lane.ErrCertificate), errors.Is(err, lane.ErrUpgradeRefused):
		return nil, err
	}
	d.log.Info("CDN lane failed over ECH; dialing without it", "err", err)
	cfg.ECHConfigList = nil
	if l, err = d.dialEdge(ctx, cfg); err == nil {
		d.mu.Lock()
		if d.echFails[network]++; d.echFails[network] >= echFailLimit {
			d.echOff[network] = time.Now().Add(echOffFor)
			delete(d.echFails, network)
		}
		d.mu.Unlock()
	}
	return l, err
}

// dialEdge is one attempt at a CDN lane, with the retries a browser makes.
func (d *dialer) dialEdge(ctx context.Context, cfg lane.DialConfig) (*lane.Lane, error) {
	l, err := lane.Dial(ctx, cfg)
	var rejected *utls.ECHRejectionError
	if errors.As(err, &rejected) && len(rejected.RetryConfigList) > 0 {
		// The CDN has moved to another key, and says which: once, as a browser does.
		cfg.ECHConfigList = rejected.RetryConfigList
		l, err = lane.Dial(ctx, cfg)
	}
	if errors.Is(err, lane.ErrCertificate) && !cfg.NoTrustAnchors {
		// The edge may have picked a certificate for the roots Chrome says it has, which this
		// device need not have: once more, without saying so. The lanes after that resume its TLS
		// session, which needs no certificate, so they can say so again. Where the edge does not
		// resume, each would fail first: from the second on, none says so.
		cfg.NoTrustAnchors = true
		if l, err = lane.Dial(ctx, cfg); err == nil {
			d.mu.Lock()
			d.unlistedOK++
			d.mu.Unlock()
		}
	}
	return l, err
}

// abandoned reports whether a dial's caller gave up on it: the pool
// closed and cancelled the dial, as it does when the session ends, the
// device leaves the network or the daemon stops waiting for it, rather
// than the dial running out of time.
// A dial cut short so says nothing about the network. Nothing is learned
// from one: the verdicts and the remembered mode outlive the dialer in the
// store the process shares, so one cancelled search would otherwise keep
// the cover domain off the network for hours and the node's address for
// minutes, and two cancelled dials would forget a mode that works.
func abandoned(ctx context.Context) bool {
	return errors.Is(ctx.Err(), context.Canceled)
}

// release gives a lane's address back once the lane has ended, or at once
// if it never opened, and says whether the lane ever logged in: an address
// whose lanes never do is left alone for a while.
func (d *dialer) release(l *lane.Lane, err error, done func(ok bool)) {
	if err != nil || l == nil {
		done(false)
		return
	}
	go func() {
		<-l.Done()
		_, ok := l.Welcome()
		done(ok)
	}()
}

// giveBack gives an address back without judging it, for a dial that was
// abandoned. It takes the place of the function takeAddr returned.
func (d *dialer) giveBack(addr string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.giveBackLocked(addr)
}

func (d *dialer) giveBackLocked(addr string) {
	if d.laneAddrs[addr]--; d.laneAddrs[addr] <= 0 {
		delete(d.laneAddrs, addr)
	}
}

// poolLane converts without wrapping a nil *lane.Lane in a non-nil
// interface.
func poolLane(l *lane.Lane, err error) (sched.PoolLane, error) {
	if err != nil || l == nil {
		return nil, err
	}
	return l, nil
}

// takeAddr returns the node address a new direct lane should use, and the
// function that gives it back when that lane has ended. With one address
// nothing changes; with more, the lanes spread so that each address carries
// one at a time, which is what a browser shows per address.
func (d *dialer) takeAddr() (string, func(ok bool)) { return d.takeThisAddr("") }

// takeThisAddr is takeAddr for a given address; empty means the least used.
// A mode search puts every attempt on one address, because a censor that
// blocks an address blocks it for every name, so what the search learns is
// about that address (see blocked).
func (d *dialer) takeThisAddr(want string) (string, func(ok bool)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	best := ""
	switch {
	case want != "":
		best = want
	default:
		// The address carrying the fewest lanes, among those not being
		// left alone. An address that never works carries none, so without
		// that check it would be chosen every time.
		for _, a := range d.nodes {
			if now.Before(d.addrBad[a]) {
				continue
			}
			if best == "" || d.laneAddrs[a] < d.laneAddrs[best] {
				best = a
			}
		}
		if best == "" {
			// Every address is being left alone: take the one whose turn
			// comes soonest, so the session still has somewhere to go.
			best = d.nodes[0]
			for _, a := range d.nodes {
				if d.addrBad[a].Before(d.addrBad[best]) {
					best = a
				}
			}
		}
	}
	d.laneAddrs[best]++
	spent := false
	return best, func(ok bool) {
		d.mu.Lock()
		defer d.mu.Unlock()
		if spent {
			return
		}
		spent = true
		d.giveBackLocked(best)
		if len(d.nodes) == 1 {
			return // nowhere else to go; blocked() handles the address
		}
		if ok {
			delete(d.addrFails, best)
			delete(d.addrBad, best)
			return
		}
		d.addrFails[best]++
		wait := addrBadMin << min(d.addrFails[best]-1, 16)
		d.addrBad[best] = time.Now().Add(min(wait, addrBadMax))
		d.log.Debug("leaving a node address alone for a while", "addr", best,
			"for", min(wait, addrBadMax), "fails", d.addrFails[best])
	}
}

func (d *dialer) laneConfig(req sched.DialRequest, cellular bool) lane.DialConfig {
	return lane.DialConfig{
		Addr:            d.node,
		Pins:            d.pins,
		OwnPins:         d.ownPins,
		RootCAs:         d.cfg.RootCAs,
		SessionCache:    d.sessions,
		DialContext:     d.cfg.DialContext,
		Control:         d.cfg.Control,
		KeyID:           d.keyID,
		DeviceKey:       d.deviceKey,
		SessionID:       req.SessionID,
		Join:            req.Join,
		Cellular:        cellular,
		Redundant:       d.cfg.Redundant,
		Capped:          req.Capped,
		TakeFirstPacket: req.TakeFirstPacket,
		Lane: lane.Options{
			Handler:    req.Handler,
			Planner:    req.Planner,
			Profiles:   d.profiles,
			InitialRTT: req.InitialRTT,
			Limiter:    req.Limiter,
			Urgent:     urgent(d.cfg.Redundant),
			Logger:     d.log,
		},
	}
}

// urgent is the size up to which a lane's packets go first: what gaming mode copies, or the default.
func urgent(redundant bool) int {
	if redundant {
		return sched.RedundantMaxSize
	}
	return 0
}

// watch learns from a lane's outcome: whether it logged in decides the
// carrier and whether a remembered SNI mode still works.
func (d *dialer) watch(l *lane.Lane, err error, carrier lane.Carrier, c Choice, network string) {
	if err != nil {
		d.refused(network, c, err)
		d.outcome(false, carrier, c, network)
		return
	}
	go func() {
		select {
		case <-l.Welcomed():
		case <-l.Done():
		}
		_, ok := l.Welcome()
		d.outcome(ok, carrier, c, network)
		if ok && carrier == lane.Direct {
			d.follow(l, c, network)
		}
	}()
}

func (d *dialer) outcome(ok bool, carrier lane.Carrier, c Choice, network string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.learnLocked(network)
	if carrier == lane.CDN {
		if ok {
			d.cdnFails, d.provenCDN = 0, d.onCDN
		} else if d.cdnFails++; d.cdnFails >= directFailLimit {
			// The CDN is failing too: try direct again.
			d.cdnFails, d.directFails, d.onCDN = 0, 0, false
			d.backToCutLocked(network)
			d.log.Info("CDN lanes failing; trying direct again")
		}
		return
	}
	if ok {
		if d.onCDN {
			d.log.Info("direct lanes work again; leaving the CDN")
		}
		d.directFails, d.onCDN, d.provenCDN, d.modeFails = 0, false, false, 0
		// A direct lane that logged in says nothing on this network
		// intercepts TLS: its login is bound to the TLS it ran over, and
		// only the node can answer one bound to a session of its own. So
		// whatever made an earlier lane's certificate fail its check here
		// — a captive portal, most often — is gone, and the CDN is on
		// offer again rather than written off for the rest of the day
		// (see refused).
		if _, locked := d.intercepted[network]; locked {
			d.rememberLocked(d.intercepted, network, verdictIntercepted, time.Time{})
			d.log.Info("a direct lane logged in, so TLS is not intercepted here after all; the CDN is on offer again", "network", network)
		}
		if d.cfg.SNIMode == SNIAuto && c.Mode != SNIAuto {
			c.Cover = d.cfg.Profile.CoverDomain
			// At says when the mode was first chosen here, so that a mode
			// that keeps working still runs out (see Choice.At). A lane
			// that confirms the mode already remembered keeps its time,
			// unless that time has run out: the mode was just worked out
			// again, and a mode settled now is settled from now. Keeping
			// the old time would leave the choice stale for good, and
			// every lane would search the modes again, sending the cover
			// domain to a network that reset it and taking every lane to
			// one address (see tryModes).
			c.At = time.Now()
			if old, ok := d.modes.Mode(network); ok && old.Mode == c.Mode && old.Name == c.Name &&
				old.Cover == c.Cover && !old.At.IsZero() && !d.stale(old) {
				c.At = old.At
			}
			d.modes.SetMode(network, c)
		}
		return
	}
	d.directFails++
	if d.directFails >= directFailLimit && !d.onCDN && d.cdnOnOfferLocked(network) {
		d.onCDN = true
		d.log.Info("direct lanes failing; switching to the CDN carrier")
	}
	if d.cfg.SNIMode == SNIAuto && c.Mode != SNIAuto {
		if d.modeFails++; d.modeFails >= modeFailLimit {
			// The remembered mode stopped working here: work it out
			// again, starting from Own.
			d.modes.ForgetMode(network)
			d.modeFails = 0
		}
	}
}

// refused learns from a lane that failed with err: if what the server
// served is a certificate the device itself trusts, something on network
// intercepts TLS, and no lane goes by the CDN there for interceptedFor.
//
// Only that says anything about the CDN. Its edge is checked by name
// alone, which an interceptor the device trusts passes and a captive
// portal's certificate or a censor's self-signed one does not, so a
// certificate that merely failed the check leaves the CDN on offer: it is
// the route the client is left with where the node's address is blocked
// (design §9), and a censor that could take it away by serving one
// certificate could take the client off the network altogether.
func (d *dialer) refused(network string, c Choice, err error) {
	if !errors.Is(err, lane.ErrIntercepted) {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.learnLocked(network)
	now := time.Now()
	if !now.Before(d.intercepted[network]) {
		d.log.Warn("a lane was served a certificate the device trusts in the node's place; not using the CDN on this network",
			"network", network, "for", interceptedFor, "mode", c.label(), "err", err)
	}
	d.rememberLocked(d.intercepted, network, verdictIntercepted, now.Add(interceptedFor))
	if network == d.network && d.onCDN {
		d.onCDN = false
		d.directFails = 0
	}
}

// blocked learns from a search. An attempt whose ClientHello went out and
// that then failed, other than by the server answering as a web server
// does or by a certificate that failed the check, or that never heard back,
// was blocked. If Own was, the cover domain is not tried on this network
// for ownBlockedFor. If no mode logged in and two were blocked, the block
// is on the address, and no direct lane is tried for residualWait. An
// attempt that never got its ClientHello out says nothing about either:
// the network may simply be down.
//
// A search that left out a mode whose lanes are frozen here (see cut.go)
// is different: those lanes logged in, so the block is not on the address.
// Lanes go by the CDN then, if it is on offer, and otherwise in that mode
// again, at once.
func (d *dialer) blocked(network string, attempts []*attempt, won *attempt, hello, cut map[*attempt]bool) {
	n := 0
	own := false
	for _, a := range attempts {
		if a == won || !hello[a] || a.refused {
			continue
		}
		// An attempt still open when the search ended never heard back.
		silent := !cut[a] && !a.login
		if cut[a] || silent {
			n++
			own = own || a.c.Mode == SNIOwn
		}
	}
	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	d.learnLocked(network)
	if own {
		d.rememberLocked(d.ownBlocked, network, d.ownVerdict(), now.Add(ownBlockedFor))
		d.log.Info("the cover domain looks blocked here; not trying it for a while", "network", network, "for", ownBlockedFor)
	}
	switch {
	case won != nil:
	case len(hello) > 0 && d.anyCutLocked(network):
		if d.cdnOnOfferLocked(network) {
			d.onCDN = d.onCDN || network == d.network
			d.log.Info("the SNI modes that log in here have their lanes frozen; switching to the CDN carrier", "network", network)
		} else {
			d.backToCutLocked(network)
		}
	case n >= 2:
		wait := residualWait + time.Duration(d.rng.Int64N(int64(residualWait/5)))
		d.rememberLocked(d.quiet, network, d.quietVerdict(), now.Add(wait))
		d.log.Info("the node's address looks blocked here; waiting it out", "network", network, "for", wait.Round(time.Second))
	}
}

// The keys a dialer's verdicts go by in a VerdictStore: a blocked cover domain is that name's, and a
// block on an address is that address's, so another node, or another cover domain, starts afresh.
const verdictIntercepted = "intercepted"

func (d *dialer) ownVerdict() string   { return "own " + d.cfg.Profile.CoverDomain }
func (d *dialer) quietVerdict() string { return "quiet " + d.node }

// cutVerdict is a mode's: whether its lanes are frozen depends on the name and on whose address it is.
func (d *dialer) cutVerdict(c Choice) string {
	return "cut " + d.node + " " + c.Mode.String() + " " + c.Name
}

func (d *dialer) uncutVerdict() string { return "uncut " + d.node }

// learnLocked reads what the store knows about network into the dialer's maps, once. d.mu held.
func (d *dialer) learnLocked(network string) {
	vs, ok := d.modes.(VerdictStore)
	if !ok || d.learned[network] {
		return
	}
	d.learned[network] = true
	for _, v := range []struct {
		m   map[string]time.Time
		key string
	}{{d.ownBlocked, d.ownVerdict()}, {d.quiet, d.quietVerdict()}, {d.intercepted, verdictIntercepted}, {d.uncut, d.uncutVerdict()}} {
		if until := vs.Verdict(network, v.key); until.After(v.m[network]) {
			v.m[network] = until
		}
	}
	for _, c := range d.candidates() {
		key := d.cutVerdict(c)
		if until := vs.Verdict(network, key); !until.IsZero() {
			if d.cut[key] == nil {
				d.cut[key] = map[string]time.Time{}
			}
			d.cut[key][network] = until
		}
	}
}

// rememberLocked records a verdict in the dialer and in the store; a zero until forgets it. d.mu held.
func (d *dialer) rememberLocked(m map[string]time.Time, network, key string, until time.Time) {
	if until.IsZero() {
		delete(m, network)
	} else {
		m[network] = until
	}
	if vs, ok := d.modes.(VerdictStore); ok {
		vs.SetVerdict(network, key, until)
	}
}

// stallBound is how long a mode whose TCP handshake took connect may go
// without progress before the next mode is tried alongside it.
func (d *dialer) stallBound(connect time.Duration) time.Duration {
	return min(max(modeStallRTTs*connect, d.stallMin), d.stallMax)
}

// usableAddrs are the node's addresses a search may race, its first address first: those not being
// left alone, or all of them while every one is.
func (d *dialer) usableAddrs() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	var out []string
	for _, a := range d.nodes {
		if !now.Before(d.addrBad[a]) {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return slices.Clone(d.nodes)
	}
	return out
}

// happyDelay is how long an address has to answer before the next is tried beside it (RFC 8305).
const happyDelay = 250 * time.Millisecond

// race connects to whichever of addrs answers first, starting the next whenever the last has failed
// or gone happyDelay unanswered, as a browser does across a name's addresses.
func (d *dialer) race(ctx context.Context, network string, addrs []string) (net.Conn, string, time.Duration, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel() // the attempts still connecting
	type result struct {
		c    net.Conn
		addr string
		took time.Duration
		err  error
	}
	results := make(chan result, len(addrs))
	next, pending := 0, 0
	start := func() {
		a := addrs[next]
		next, pending = next+1, pending+1
		go func() {
			began := time.Now()
			c, err := d.connect(ctx, network, a)
			results <- result{c, a, time.Since(began), err}
		}()
	}
	start()
	timer := time.NewTimer(happyDelay)
	defer timer.Stop()
	var errs []error
	for pending > 0 {
		select {
		case r := <-results:
			pending--
			if r.err == nil {
				go func(n int) { // close any that connect after the winner
					for range n {
						if late := <-results; late.c != nil {
							late.c.Close()
						}
					}
				}(pending)
				return r.c, r.addr, r.took, nil
			}
			errs = append(errs, fmt.Errorf("%s: %w", r.addr, r.err))
			if next < len(addrs) {
				start()
				timer.Reset(happyDelay)
			}
		case <-timer.C:
			if next < len(addrs) {
				start()
				timer.Reset(happyDelay)
			}
		}
	}
	return nil, "", 0, errors.Join(errs...)
}

// connect opens the TCP connection for tryModes, which needs to know when
// it is up. It does what lane.Dial does when left to open the connection
// itself.
func (d *dialer) connect(ctx context.Context, network, addr string) (net.Conn, error) {
	if d.cfg.DialContext != nil {
		return d.cfg.DialContext(ctx, network, addr)
	}
	return lane.Dialer(d.cfg.Control).DialContext(ctx, network, addr)
}

// tryModes opens a lane on a network the client hasn't seen and finds out
// which SNI mode to use there (design §9). It tries the modes one after
// another, the best disguise first: Own, then Borrowed, then None. A weaker
// mode's ClientHello is sent only once the mode before it has
//
//   - failed after its own ClientHello went out (the connection was reset,
//     the handshake failed, or the login did), in which case the next mode
//     starts at once; or
//   - made no progress for stallBound, in which case it is left running
//     and the next mode starts alongside it.
//
// The first attempt to log in is kept and its mode remembered for the
// network. Where Own works, then, Own is what is chosen, and no other
// ClientHello is sent.
//
// A connection that fails before its ClientHello is sent says nothing
// about the name, since every mode connects to the same address. No weaker
// mode is tried on account of it, and nothing follows it: once the
// attempts already under way have ended, the dial fails as it would with a
// settled mode, and the pool dials again.
//
// The first WireGuard packet rides in an attempt's login, as it does with a
// settled mode, while that attempt is the only one under way: so where the
// first mode works it reaches the node within two round trips, and after a
// mode has failed outright it rides in the next one's login. Once two
// attempts are under way no further login carries it, and it goes out on
// the chosen lane as soon as that lane is chosen. See modeSearch.take.
func (d *dialer) tryModes(ctx context.Context, req sched.DialRequest, network string, cellular bool) (sched.PoolLane, error) {
	cands := d.candidatesOn(network)
	if len(cands) == 0 {
		return nil, errNoModes
	}
	caller := ctx
	ctx, cancel := context.WithCancel(ctx)
	defer cancel() // stops the attempts that are still connecting
	// Every attempt goes to the same address: the first races the node's addresses, and the one that
	// answers counts as a lane on it while the search runs, so the next lane prefers another.
	s := &modeSearch{
		d: d, ctx: ctx, req: req, cellular: cellular, addrs: d.usableAddrs(),
		// Each attempt sends at most one event of each kind, so no send
		// blocks, even after the search has returned.
		events: make(chan attemptEvent, attemptEventKinds*len(cands)),
		over:   make(chan struct{}),
	}
	stall := time.NewTimer(time.Hour)
	stall.Stop()
	defer stall.Stop()

	var (
		attempts []*attempt
		errs     []error
		open     int  // attempts that have neither failed nor logged in
		halted   bool // a connection failed before its ClientHello: try no more modes
		// The attempts whose ClientHello went out, and those that failed
		// after it without the server answering as a web server would.
		hello = map[*attempt]bool{}
		cut   = map[*attempt]bool{}
	)
	// start begins the next mode's attempt, and says why in the log.
	// stalled is the attempt whose wait ran out, if that is the reason.
	start := func(stalled *attempt, why string, args ...any) {
		a := &attempt{c: cands[len(attempts)]}
		if !s.begin(a, stalled) {
			return
		}
		if len(attempts) > 0 {
			d.log.Debug(why, append(args, "next", a.c.Mode, "network", network)...)
		}
		attempts = append(attempts, a)
		open++
		stall.Stop() // its wait starts when its ClientHello goes out
		go s.run(a)
	}
	finish := func() (sched.PoolLane, error) {
		won, l, losers := s.end(attempts)
		for _, loser := range losers {
			s.discard(loser)
		}
		// An attempt still open when the caller gave up never heard back
		// only because it was not given the time.
		learn := won != nil || !abandoned(caller)
		if learn {
			d.blocked(network, attempts, won, hello, cut)
		}
		switch addr, release := s.taken(); {
		case release == nil:
		case !learn:
			d.giveBack(addr)
		default:
			d.release(l, nil, release)
		}
		if won == nil {
			if learn {
				d.outcome(false, lane.Direct, Choice{}, network)
			}
			return nil, fmt.Errorf("tectonic: no SNI mode logged in: %w", errors.Join(errs...))
		}
		d.log.Info("SNI mode chosen for network", "mode", won.c.Mode, "sni", won.c.Name, "network", network)
		d.outcome(true, lane.Direct, won.c, network)
		go d.follow(l, won.c, network)
		return l, nil
	}

	start(nil, "")
	for {
		select {
		case ev := <-s.events:
			newest := ev.a == attempts[len(attempts)-1]
			switch ev.kind {
			case loggedIn:
				return finish()
			case helloSent, loginSent:
				// The step before this one was answered. Give the next
				// one as long.
				if ev.kind == helloSent {
					ev.a.wait = d.stallBound(ev.rtt)
					hello[ev.a] = true
				} else {
					ev.a.login = true
				}
				if newest && len(attempts) < len(cands) && !halted {
					stall.Reset(ev.a.wait)
				}
			case failed:
				open--
				errs = append(errs, fmt.Errorf("%v: %w", ev.a.c.label(), ev.err))
				switch {
				case !ev.sent:
					halted = true
				case errors.Is(ev.err, lane.ErrCertificate):
					// Not a block: an interceptor, or the wrong server.
					ev.a.refused = true
					d.refused(network, ev.a.c, ev.err)
				case !errors.Is(ev.err, lane.ErrLoginFailed):
					cut[ev.a] = true
				}
				if newest {
					stall.Stop()
				}
				switch {
				case newest && len(attempts) < len(cands) && !halted:
					start(nil, "SNI mode failed; trying the next", "mode", ev.a.c.Mode, "sni", ev.a.c.Name, "err", ev.err)
				case open == 0:
					return finish()
				}
			}
		case <-stall.C:
			if len(attempts) < len(cands) && !halted {
				newest := attempts[len(attempts)-1]
				start(newest, "SNI mode is getting no answer; trying the next alongside it", "mode", newest.c.Mode)
			}
		case <-ctx.Done():
			errs = append(errs, ctx.Err())
			return finish()
		}
	}
}

// modeSearch is one run of tryModes.
type modeSearch struct {
	d        *dialer
	ctx      context.Context
	req      sched.DialRequest
	cellular bool
	addrs    []string // the node's addresses the first attempt races
	events   chan attemptEvent
	over     chan struct{} // closed when the search returns
	// won is the attempt that was chosen. Only its lane's events reach the
	// pool.
	won atomic.Pointer[attempt]

	mu       sync.Mutex
	addr     string     // the one address every attempt goes to, once one has answered
	release  func(bool) // gives addr back (see takeThisAddr)
	finished bool
	live     int      // attempts started that have not failed
	newest   *attempt // the last one started
	first    []byte   // the first packet, once it has been taken from the pool
	carrier  *attempt // the attempt whose login it went out with, while that attempt is open
}

// attempt is one SNI mode's try at logging in.
type attempt struct {
	c Choice
	// wait is the attempt's stallBound, login whether its login has been
	// sent, and refused whether it failed on the server's certificate, as
	// far as tryModes's loop has heard. Only the loop's goroutine uses them.
	wait    time.Duration
	login   bool
	refused bool

	// Guarded by modeSearch.mu.
	l    *lane.Lane // from when its login has been written
	dead bool       // it ended without logging in
}

// What an attempt tells tryModes's loop.
const (
	helloSent = iota // TCP is up and the ClientHello is on its way
	loginSent        // TLS is done and HELLO has been written
	loggedIn         // WELCOME arrived and the attempt was chosen
	failed
	attemptEventKinds
)

type attemptEvent struct {
	a    *attempt
	kind int
	rtt  time.Duration // helloSent: how long the TCP handshake took
	err  error         // failed: why
	sent bool          // failed: whether its ClientHello had gone out
}

// run makes one attempt and reports how it goes.
func (s *modeSearch) run(a *attempt) {
	cfg := s.d.laneConfig(s.req, s.cellular)
	cfg.SNIMode = lane.SNIMode(a.c.Mode)
	cfg.ServerName = a.c.Name
	sent := false
	conn, addr, took, err := s.connect()
	if err == nil {
		sent = true
		s.events <- attemptEvent{a: a, kind: helloSent, rtt: took}
		cfg.Addr = addr
		cfg.DialContext = func(context.Context, string, string) (net.Conn, error) { return conn, nil }
	}
	cfg.TakeFirstPacket = nil
	if s.req.TakeFirstPacket != nil {
		cfg.TakeFirstPacket = func() []byte { return s.take(a) }
	}
	cfg.Lane.Handler = s.handler(a)

	var l *lane.Lane
	if err == nil {
		l, err = lane.Dial(s.ctx, cfg)
	}
	if err == nil {
		s.mu.Lock()
		a.l = l
		finished, won := s.finished, s.won.Load() == a
		s.mu.Unlock()
		switch {
		case won:
			return // chosen already, from its lane's Welcome
		case finished:
			s.discard(l) // the search ended while this was connecting
			return
		}
		s.events <- attemptEvent{a: a, kind: loginSent}
		select {
		case <-l.Done():
			if err = l.Err(); err == nil {
				err = lane.ErrClosed
			}
		case <-s.over:
			return // chosen, or discarded by tryModes
		}
	}
	if s.fail(a) {
		s.events <- attemptEvent{a: a, kind: failed, err: err, sent: sent}
	}
}

// connect opens an attempt's TCP connection: the first races the node's addresses, and the rest go to
// the one that answered. It returns the address and how long its TCP handshake took.
func (s *modeSearch) connect() (net.Conn, string, time.Duration, error) {
	s.mu.Lock()
	addr := s.addr
	s.mu.Unlock()
	if addr != "" {
		began := time.Now()
		c, err := s.d.connect(s.ctx, "tcp", addr)
		return c, addr, time.Since(began), err
	}
	c, addr, took, err := s.d.race(s.ctx, "tcp", s.addrs)
	if err != nil {
		return nil, "", 0, err
	}
	s.mu.Lock()
	if s.addr == "" {
		s.addr = addr
		_, s.release = s.d.takeThisAddr(addr)
	}
	s.mu.Unlock()
	return c, addr, took, nil
}

// taken is the search's address and what gives it back, or nil if no attempt connected.
func (s *modeSearch) taken() (string, func(bool)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addr, s.release
}

// begin counts a in as the newest attempt. It refuses if an attempt has
// logged in and the loop has yet to hear of it. stalled is the attempt
// whose wait ran out, if that is why a is starting; begin also refuses if
// stalled has sent its login with the first packet in the meantime: the
// login gets a wait of its own, which starts when the loop hears of it.
func (s *modeSearch) begin(a, stalled *attempt) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.won.Load() != nil {
		return false
	}
	if stalled != nil && s.carrier == stalled && !stalled.login {
		return false
	}
	s.live++
	s.newest = a
	return true
}

// take is an attempt's TakeFirstPacket: lane.Dial calls it the moment TLS
// completes, and what it returns goes out in the same record as HELLO.
//
// The packet must reach the session the pool ends up with, and no other
// session that lives. So an attempt gets it for its login only while it is
// the only attempt under way: the newest, with every one before it failed.
// Another attempt then starts only when this one has failed, or when its
// login has gone a whole stallBound without an answer, and those are the
// only two cases in which the carrier is given up for another. Its packet
// is then sent again on the lane that is chosen (see welcomed), so it is
// not lost with a mode that turned out to be blocked.
//
// One case cannot be told apart from here. If the carrier's login reached
// the node and was accepted, and WELCOME then never came back or came too
// late, the node has started a session and passed the packet on, and the
// packet goes again on the chosen lane. That first session has no lanes,
// and the node drops it when its resume window ends; WireGuard discards the
// second copy as a replay. Not sending it again would lose the packet in
// the likelier case, that the login never arrived or was refused.
func (s *modeSearch) take(a *attempt) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.finished || s.live != 1 || s.newest != a || s.carrier != nil {
		// With two attempts under way the packet waits for the one that
		// is chosen. After the search the pool's own hand-over is running:
		// the packet is the chosen lane's, or back in the pool's queue.
		return nil
	}
	if s.first == nil {
		s.first = s.req.TakeFirstPacket()
	}
	if len(s.first) == 0 {
		return nil
	}
	s.carrier = a
	return s.first
}

// fail records that a ended without logging in. It reports false if that
// no longer matters: a was chosen, or the search is over.
func (s *modeSearch) fail(a *attempt) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.finished || s.won.Load() == a {
		return false
	}
	a.dead = true
	s.live--
	if s.carrier == a {
		s.carrier = nil
	}
	return true
}

// welcomed runs on a's lane when WELCOME arrives, before the lane reads
// anything else. The first attempt to get here is chosen, so everything its
// lane receives from now on reaches the pool.
func (s *modeSearch) welcomed(a *attempt, l *lane.Lane) {
	s.mu.Lock()
	if s.finished || a.dead || s.won.Load() != nil {
		s.mu.Unlock()
		return
	}
	a.l = l
	s.won.Store(a)
	var pkt []byte
	if s.carrier != a {
		// The first packet, if the pool has handed it over, went with an
		// attempt that failed or is being given up. If the pool still has
		// it, the pool sends it when the dial returns.
		pkt = s.first
	}
	s.carrier = a
	s.mu.Unlock()
	if len(pkt) > 0 {
		l.Send(pkt)
	}
	s.events <- attemptEvent{a: a, kind: loggedIn}
}

// end closes the search. It returns the attempt that was chosen and its
// lane, if any, and the lanes of the others that got as far as sending
// their login.
func (s *modeSearch) end(attempts []*attempt) (won *attempt, l *lane.Lane, losers []*lane.Lane) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.finished = true
	close(s.over)
	won = s.won.Load()
	for _, a := range attempts {
		switch {
		case a == won:
			l = a.l
		case a.l != nil:
			losers = append(losers, a.l)
		}
	}
	return won, l, losers
}

// discard closes the lane of an attempt that wasn't chosen.
func (s *modeSearch) discard(l *lane.Lane) {
	if _, ok := l.Welcome(); ok && !s.req.Join {
		// It started a session of its own; end it on the server.
		l.SendClose(wire.CloseNormal)
		return
	}
	l.Close()
}

// handler passes a lane's events on to the pool once its attempt has been
// chosen. The others' are dropped: they belong to no session of the pool's.
func (s *modeSearch) handler(a *attempt) lane.Handler {
	h := s.req.Handler
	chosen := func() bool { return s.won.Load() == a }
	return lane.Handler{
		Welcome: func(l *lane.Lane, w wire.Welcome) {
			s.welcomed(a, l)
			if chosen() && h.Welcome != nil {
				h.Welcome(l, w)
			}
		},
		Data: func(l *lane.Lane, pkt []byte) {
			if chosen() && h.Data != nil {
				h.Data(l, pkt)
			}
		},
		Lost: func(l *lane.Lane, lost wire.Lost) {
			if chosen() && h.Lost != nil {
				h.Lost(l, lost)
			}
		},
		Idle: func(l *lane.Lane) {
			if chosen() && h.Idle != nil {
				h.Idle(l)
			}
		},
		Retire: func(l *lane.Lane) {
			if chosen() && h.Retire != nil {
				h.Retire(l)
			}
		},
		Close: func(l *lane.Lane, r wire.CloseReason) {
			if chosen() && h.Close != nil {
				h.Close(l, r)
			}
		},
		End: func(l *lane.Lane) {
			if chosen() && h.End != nil {
				h.End(l)
			}
		},
	}
}
