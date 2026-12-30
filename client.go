// Package tectonic carries WireGuard over a small pool of short-lived TLS 1.3
// connections called lanes. Packets travel across the lanes unordered, so a
// stall on one lane never holds up the others, and to anyone watching the
// network each lane is Chrome loading an ordinary website.
//
// This file is the client's public API. Dial takes the `tectonic` profile
// block the hub returns and gives back a net.PacketConn: everything written
// to it goes to the node's WireGuard, and everything WireGuard sends back
// can be read from it. A daemon brings up a loopback UDP listener, points
// WireGuard's endpoint at it, and relays between the two.
//
// See docs/design.md for how it works and why.
package tectonic

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"sync"
	"syscall"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/pangeavpn/tectonic/lane"
	"github.com/pangeavpn/tectonic/sched"
	"github.com/pangeavpn/tectonic/shape"
	"github.com/pangeavpn/tectonic/wire"
)

// Profile is the `tectonic` block the hub returns when the user connects
// (design §4, step 1).
type Profile struct {
	// Node is the node's address, "203.0.113.7:443". The port defaults
	// to 443.
	Node string `json:"node"`
	// Nodes are more addresses of the same node, which lanes are spread
	// across so that each address carries one at a time. A browser
	// coalesces onto one connection per address, so two lanes to one
	// address are what a count of connections per address sees; two
	// addresses of one node look like a name with two A records, which is
	// what any CDN looks like. The node needs no change: it already
	// answers on every address it listens on.
	//
	// They are the same node, so the cover domain, the pins and the
	// credential are the same. The port defaults to 443 as Node's does.
	Nodes []string `json:"nodes,omitempty"`
	// CoverDomain is the node's own domain, used in Own mode.
	CoverDomain string `json:"cover_domain"`
	// KeyID and DeviceKey are the credential the hub issued for this node:
	// a 20-byte key_id and the 32-byte device_key derived from it.
	KeyID     []byte `json:"key_id"`
	DeviceKey []byte `json:"device_key"`
	// Pins are base64 SHA-256 hashes of the node's default certificate's
	// public key, checked in Borrowed and None mode. Without them, None
	// mode accepts a certificate for the node's IP address from a trusted
	// root instead; with them, it accepts nothing else.
	Pins []string `json:"pins,omitempty"`
	// OwnPins are base64 SHA-256 hashes of the public keys the node's own
	// certificate may hold. When set, Own mode accepts the certificate only
	// if it is valid for the cover domain and its key matches one of them,
	// so an interceptor whose CA the device trusts never sees a login. Give
	// the next key's pin too before a renewal changes the key.
	OwnPins []string `json:"own_pins,omitempty"`
	// BorrowedSNI is the hub's list of names to borrow on SNI-allowlist
	// networks.
	BorrowedSNI []string `json:"borrowed_sni,omitempty"`
	// CDN is the optional route through a CDN, for when the node's IP is
	// blocked.
	CDN *CDNRoute `json:"cdn,omitempty"`
	// Shaping holds shaping profiles the hub has rolled out; WELCOME names
	// the one to use. The built-in default is always available.
	Shaping []*shape.Profile `json:"shaping,omitempty"`
}

// CDNRoute is how to reach the node through a CDN (design §10).
type CDNRoute struct {
	// Host is the CDN host name: the SNI and the HTTP Host.
	Host string `json:"host"`
	// Path is the WebSocket path the CDN forwards to the node.
	Path string `json:"path"`
	// Edge is the address to dial, if not Host on port 443.
	Edge string `json:"edge,omitempty"`
	// ECH, if set, is the ECHConfigList the CDN publishes for Host, as Chrome finds in DNS: the
	// ClientHello then names the CDN's public name, and Host goes encrypted.
	ECH []byte `json:"ech,omitempty"`
}

// ParseProfile decodes a profile block from JSON.
func ParseProfile(data []byte) (Profile, error) {
	var p Profile
	err := json.Unmarshal(data, &p)
	return p, err
}

// SNIMode chooses what a lane's ClientHello names (design §9).
type SNIMode int

const (
	// SNIAuto uses the mode remembered for the current network. On a
	// network not seen before it tries Own for the first lane, then
	// Borrowed, then None, moving on only when the mode before has failed
	// or got no answer, and remembers the one that logs in.
	SNIAuto SNIMode = iota
	// SNIOwn names the node's cover domain.
	SNIOwn
	// SNIBorrowed names a domain the network allows.
	SNIBorrowed
	// SNINone sends no server name.
	SNINone
)

func (m SNIMode) String() string {
	if m == SNIAuto {
		return "auto"
	}
	return lane.SNIMode(m).String()
}

// Choice is an SNI mode and, for Borrowed, the name borrowed.
type Choice struct {
	Mode SNIMode `json:"mode"`
	Name string  `json:"name,omitempty"`
	// Cover is the profile's cover domain when the choice was remembered.
	// A weaker mode remembered without the cover domain the profile has now
	// was chosen without Own on offer, so the client works the mode out
	// again, Own first.
	Cover string `json:"cover,omitempty"`
	// At is when this mode was first chosen on the network, not when it was
	// last used. A mode weaker than Own is worked out again once it is
	// WeakerModeFor old, so one reset doesn't settle a network on a
	// borrowed name for as long as the client runs. Zero counts as old.
	At time.Time `json:"at,omitzero"`
}

// WeakerModeFor is how long a remembered mode weaker than Own is kept
// before the client works the mode out again, Own first. It matches how
// long a cover domain that was cut stays off the list, so when the weaker
// mode runs out the cover domain is on offer again.
const WeakerModeFor = ownBlockedFor

// ModeStore remembers which SNI mode works on each network, so the next
// connection goes straight to it. Implementations must be safe for
// concurrent use; a daemon would persist them.
type ModeStore interface {
	Mode(network string) (Choice, bool)
	SetMode(network string, c Choice)
	ForgetMode(network string)
}

// VerdictStore is what a ModeStore may also keep: until when a network blocks the cover domain or the
// node's address, so a new Conn there neither sends that name again nor dials while the block lasts.
type VerdictStore interface {
	Verdict(network, key string) time.Time
	SetVerdict(network, key string, until time.Time) // a zero until forgets the verdict
}

// NewMemoryModeStore returns a ModeStore, and VerdictStore, that lives only in memory.
func NewMemoryModeStore() ModeStore {
	return &memoryModes{m: map[string]Choice{}, v: map[[2]string]time.Time{}}
}

type memoryModes struct {
	mu sync.Mutex
	m  map[string]Choice
	v  map[[2]string]time.Time
}

func (s *memoryModes) Mode(n string) (Choice, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.m[n]
	return c, ok
}
func (s *memoryModes) SetMode(n string, c Choice) { s.mu.Lock(); s.m[n] = c; s.mu.Unlock() }
func (s *memoryModes) ForgetMode(n string)        { s.mu.Lock(); delete(s.m, n); s.mu.Unlock() }

func (s *memoryModes) Verdict(n, k string) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.v[[2]string{n, k}]
}

func (s *memoryModes) SetVerdict(n, k string, until time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if until.IsZero() {
		delete(s.v, [2]string{n, k})
	} else {
		s.v[[2]string{n, k}] = until
	}
}

// Config configures a client.
type Config struct {
	Profile Profile
	// SNIMode forces one mode; the zero value is SNIAuto.
	SNIMode SNIMode
	// SNI is a name the user typed for Borrowed mode. It takes precedence
	// over the hub's list.
	SNI string
	// Network identifies the network the device is on (an SSID hash, a
	// carrier ID), so the SNI mode can be remembered per network. Update
	// it with Conn.SetNetwork.
	Network string
	// Modes stores the per-network SNI modes. Nil means in memory only.
	Modes ModeStore
	// Cellular tells the server the device is on cellular, where it allows
	// fewer lanes.
	Cellular bool
	// Redundant is gaming mode: light traffic rides two lanes each way, so a lane that
	// loses a segment doesn't stall it, at up to 2 Mbit/s more and a less browser-like pair of lanes.
	Redundant bool
	// Control runs on each lane's socket before it connects, for example
	// to protect it from the VPN's own routing on mobile.
	Control func(network, address string, c syscall.RawConn) error
	// DialContext replaces the TCP dialer entirely (tests, benchmarks,
	// custom routing). Control is not used when it is set. One that opens
	// real connections should start from lane.Dialer, whose keep-alive is
	// Chrome's.
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	// RootCAs verifies certificates checked by name (Own mode, the CDN).
	// Nil means the system roots.
	RootCAs *x509.CertPool
	// SessionCache, shared by a daemon's Conns, lets the first lane of the next one resume TLS as a
	// returning browser does, rather than fetch the certificate again. Nil means one per Conn.
	SessionCache utls.ClientSessionCache
	// Churn overrides lane lifetimes and byte budgets; zero means the
	// design's.
	Churn sched.Churn
	// Lanes is how many lanes a busy tunnel runs before throttle detection adds any. Zero means
	// sched.DefaultBaseLanes while it carries a load, and one, as a browser holds, while it doesn't.
	Lanes int
	// ReceiveRate, in bytes a second, is for a client that stays on one line and knows how fast that
	// line is: the lanes then offer the node no more window than the rate and a short queue fill, which
	// keeps the line from dropping what doesn't fit, and the node no longer holds a Redundant session
	// below what the path delivers. While somebody else's download or upload takes the session its place on
	// the line, they offer all they can. Zero leaves the windows to the kernel. Only for Linux with
	// CAP_NET_ADMIN: elsewhere the windows stay as they are and nothing bounds the queue.
	ReceiveRate float64
	Logger      *slog.Logger
}

// Errors returned by the client.
var (
	// ErrCredentialRejected means the key_id expired or the server revoked
	// it. Fetch a new profile from the hub.
	ErrCredentialRejected = sched.ErrCredentialRejected
	// ErrClosed is returned after Close.
	ErrClosed = net.ErrClosed
)

// recvBuffer is how many datagrams from the node can wait for ReadFrom.
// They come in bursts: when a late packet arrives, the pool hands on at
// once everything it held back for it, which can be the most it holds
// (8192) with more arriving behind. A buffer that overflows drops packets
// that had already made it across, and the TCP connections inside the
// tunnel take each for congestion.
const recvBuffer = 16384

// Conn is a datagram connection to the node's WireGuard, carried over
// Tectonic lanes. It implements net.PacketConn; the address passed to
// WriteTo is ignored, and ReadFrom always reports RemoteAddr.
type Conn struct {
	pool   *sched.Pool
	d      *dialer
	log    *slog.Logger
	local  net.Addr
	remote net.Addr

	recv      *recvQueue
	closed    chan struct{}
	closeOnce sync.Once

	rdMu       sync.Mutex
	rdDeadline time.Time
	rdWake     chan struct{}
}

// Dial checks the profile and starts connecting. It returns at once with a
// Conn that queues packets until the first lane is up; the first WireGuard
// packet written rides in with that lane's login, so it reaches the node
// within two round trips. Use WaitForSession to block until the session is
// established.
func Dial(ctx context.Context, cfg Config) (*Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d, err := newDialer(cfg)
	if err != nil {
		return nil, err
	}
	log := cfg.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	c := &Conn{
		d:      d,
		log:    log,
		local:  addr("tectonic"),
		remote: addr(d.node),
		recv:   newRecvQueue(),
		closed: make(chan struct{}),
		rdWake: make(chan struct{}),
	}
	c.pool = sched.NewPool(sched.PoolConfig{
		Dial:        d.dial,
		Receive:     c.recv.put,
		Profiles:    d.profiles,
		Churn:       cfg.Churn,
		BaseLanes:   cfg.Lanes,
		LoadLanes:   cfg.Lanes == 0,
		Redundant:   cfg.Redundant,
		ReceiveRate: cfg.ReceiveRate,
		Logger:      log,
	})
	return c, nil
}

// ReadFrom reads one datagram from the node's WireGuard.
func (c *Conn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		c.rdMu.Lock()
		dl, wake := c.rdDeadline, c.rdWake
		c.rdMu.Unlock()
		var timeout <-chan time.Time
		var timer *time.Timer
		if !dl.IsZero() {
			d := time.Until(dl)
			if d <= 0 {
				return 0, nil, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(d)
			timeout = timer.C
		}
		stop := func() {
			if timer != nil {
				timer.Stop()
			}
		}
		select {
		case <-c.recv.ready:
			stop()
			if n, ok := c.recv.takeOne(p); ok {
				return n, c.remote, nil
			}
		case <-c.closed:
			stop()
			return 0, nil, ErrClosed
		case <-c.pool.Done():
			stop()
			if err := c.pool.Err(); err != nil {
				return 0, nil, err
			}
			return 0, nil, ErrClosed
		case <-timeout:
			return 0, nil, os.ErrDeadlineExceeded
		case <-wake:
			stop() // the deadline changed; start over
		}
	}
}

// WriteTo sends one datagram to the node's WireGuard. addr is ignored.
func (c *Conn) WriteTo(p []byte, _ net.Addr) (int, error) {
	select {
	case <-c.closed:
		return 0, ErrClosed
	case <-c.pool.Done():
		if err := c.pool.Err(); err != nil {
			return 0, err
		}
		return 0, ErrClosed
	default:
	}
	if len(p) > wire.MaxBodyLen {
		return 0, fmt.Errorf("tectonic: datagram of %d bytes is too large", len(p))
	}
	c.pool.Send(p)
	return len(p), nil
}

// Close ends the session and closes every lane.
func (c *Conn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closed)
		c.pool.Close()
	})
	return nil
}

// LocalAddr returns a placeholder address; the connection has no single
// local socket.
func (c *Conn) LocalAddr() net.Addr { return c.local }

// RemoteAddr returns the node's address.
func (c *Conn) RemoteAddr() net.Addr { return c.remote }

// SetDeadline sets the read deadline. Writes never block.
func (c *Conn) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }

// SetReadDeadline sets the deadline for ReadFrom.
func (c *Conn) SetReadDeadline(t time.Time) error {
	c.rdMu.Lock()
	c.rdDeadline = t
	close(c.rdWake)
	c.rdWake = make(chan struct{})
	c.rdMu.Unlock()
	return nil
}

// SetWriteDeadline does nothing: writes are queued, never blocked.
func (c *Conn) SetWriteDeadline(time.Time) error { return nil }

// WaitForSession blocks until the first lane has logged in, the connection
// fails, or timeout passes. It matches the PangeaVPN daemon's SessionWaiter.
func (c *Conn) WaitForSession(ctx context.Context, timeout time.Duration) error {
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	return c.pool.WaitSession(ctx)
}

// SetNetwork tells the client the device moved to another network. New lanes use the SNI mode
// remembered for it, and the session moves there at once rather than waiting for its lanes to fail.
func (c *Conn) SetNetwork(network string, cellular bool) {
	if c.d.setNetwork(network, cellular) {
		c.pool.NetworkChanged()
	}
}

// NetworkReturned tells the client that the network it is on went and has come back, or that the device
// slept: its lanes are most likely dead, so the session moves onto new ones at once, as SetNetwork has
// it do on another network. The client keeps what it has learned about this one, and new lanes go by the
// carrier the last one logged in on, whatever has failed since.
func (c *Conn) NetworkReturned() {
	c.d.networkReturned()
	c.pool.NetworkChanged()
}

// Stats is a snapshot of the client.
type Stats struct {
	Lanes     int
	Session   [16]byte
	Carrier   string // "direct" or "cdn"
	Mode      Choice // the SNI mode new direct lanes use
	Throttled bool   // per-connection throttling was detected
	Sent      uint64 // datagrams sent
	Dropped   uint64 // datagrams no lane would take
	Dupes     uint64 // duplicated small packets
	// Packets from the node that arrived ahead of earlier ones and waited
	// for them; earlier packets given up on when the wait ran out; and
	// packets that arrived after being given up on.
	Held, Skipped, Late uint64
	// Lost is how many packets the node said it had dropped, which nothing
	// waited for. Reported is the same count in the other direction: what
	// this end told the node not to wait for.
	Lost, Reported uint64
	// Records is how many TLS records the session's lanes have written,
	// the ones that have ended included: what a passive observer counts,
	// where Sent counts the datagrams the tunnel carried.
	Records uint64
}

// Stats returns a snapshot of the client.
func (c *Conn) Stats() Stats {
	ps := c.pool.Stats()
	carrier, mode := c.d.state()
	return Stats{
		Lanes: ps.Lanes, Session: ps.Session, Carrier: carrier, Mode: mode, Throttled: ps.Throttled,
		Sent: ps.Scheduler.Sent, Dropped: ps.Scheduler.Dropped, Dupes: ps.Scheduler.Duplicated,
		Held: ps.Resequencer.Held, Skipped: ps.Resequencer.Skipped, Late: ps.Resequencer.Late,
		Lost: ps.Resequencer.Lost, Reported: ps.Scheduler.Reported,
		Records: ps.RecordsSent,
	}
}

type addr string

func (a addr) Network() string { return "tectonic" }
func (a addr) String() string  { return string(a) }

var _ net.PacketConn = (*Conn)(nil)

// errNoModes is returned when the profile allows no SNI mode at all.
var errNoModes = errors.New("tectonic: the profile allows no SNI mode (no cover domain and no pins)")
