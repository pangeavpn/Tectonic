package lane

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"runtime"
	"slices"
	"syscall"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/pangeavpn/tectonic/wire"
)

// SNIMode is what a direct lane puts in its ClientHello's server name
// (design §9). The server accepts any name, or none, because the login
// happens inside TLS.
type SNIMode uint8

const (
	// SNIOwn sends the node's cover domain and checks the real certificate
	// by name. SNI, DNS, IP and certificate all agree.
	SNIOwn SNIMode = iota + 1
	// SNIBorrowed sends any name the network allows and checks the node's
	// default certificate against a pin.
	SNIBorrowed
	// SNINone sends no server name, as Chrome does for https://<IP>, and
	// checks the default certificate against a pin. Only with no pins does
	// it accept a trusted certificate for the node's IP address instead.
	SNINone
)

func (m SNIMode) String() string {
	switch m {
	case SNIOwn:
		return "own"
	case SNIBorrowed:
		return "borrowed"
	case SNINone:
		return "none"
	}
	return "unknown"
}

// ParseSNIMode parses "own", "borrowed" or "none".
func ParseSNIMode(s string) (SNIMode, error) {
	for _, m := range []SNIMode{SNIOwn, SNIBorrowed, SNINone} {
		if s == m.String() {
			return m, nil
		}
	}
	return 0, fmt.Errorf("lane: unknown SNI mode %q", s)
}

// Carrier is how a lane reaches the node (design §10).
type Carrier uint8

const (
	// Direct is a TLS 1.3 connection to the node, usually on port 443.
	Direct Carrier = iota
	// CDN is a WebSocket over TLS to a CDN edge that forwards to the node.
	CDN
)

func (c Carrier) String() string {
	if c == CDN {
		return "cdn"
	}
	return "direct"
}

// DialConfig says how to open one client lane.
type DialConfig struct {
	Carrier Carrier
	// Addr is the host:port to connect to: the node for Direct, the CDN
	// edge for CDN.
	Addr string
	// SNIMode applies to Direct lanes. CDN lanes always send ServerName and
	// check the edge's certificate by name.
	SNIMode SNIMode
	// ServerName is the cover domain (Own), the allowed name (Borrowed), or
	// the CDN edge's host name (CDN). It is ignored in None mode.
	ServerName string
	// Pins are the node's default-certificate pins, for Borrowed and None.
	// In None mode a certificate for the node's IP address from a trusted
	// root is accepted only when there are none.
	Pins []Pin
	// OwnPins, if set, are the keys the node's own certificate may hold. Own
	// mode then requires a match as well as a valid certificate for the
	// name, so a TLS interceptor the device trusts is refused before the
	// login goes out.
	OwnPins []Pin
	// RootCAs verifies certificates checked by name; nil means the system
	// roots.
	RootCAs *x509.CertPool
	// SessionCache lets later lanes resume TLS like a returning browser.
	// Share one cache across a client's lanes.
	SessionCache utls.ClientSessionCache
	// DialContext opens the TCP connection. Nil means Dialer(Control).
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	// Control runs on the socket before it connects, for example to protect
	// it from a mobile VPN's own routing. Ignored when DialContext is set.
	Control func(network, address string, c syscall.RawConn) error
	// Path is the WebSocket path on the CDN edge.
	Path string
	// ECHConfigList, for a CDN lane, encrypts ServerName inside a ClientHello that names the
	// configuration's public name.
	ECHConfigList []byte
	// NoTrustAnchors leaves Chrome's list of trust anchors out of the ClientHello (see
	// chromeTrustAnchors).
	NoTrustAnchors bool
	// UserAgent overrides the CDN carrier's User-Agent.
	UserAgent string

	KeyID     wire.KeyID
	DeviceKey [wire.KeyLen]byte
	SessionID wire.SessionID // zero for a new session
	Join      bool
	Cellular  bool
	Redundant bool
	Capped    bool // the client has found each connection capped separately
	// Now is the clock for HELLO's timestamp; nil means time.Now.
	Now func() time.Time

	// FirstPacket, if set, follows HELLO in the lane's opening records, so
	// the first WireGuard packet reaches the node within two round trips.
	FirstPacket []byte
	// TakeFirstPacket, if FirstPacket is nil, is called the moment TLS
	// completes, so a packet that arrived during the handshake still makes
	// the first flight.
	TakeFirstPacket func() []byte

	// Lane configures the lane itself. Role and Raw are filled in by Dial.
	Lane Options
}

// ErrNotTLS13 is returned when the server negotiates an older TLS version.
var ErrNotTLS13 = errors.New("lane: server did not negotiate TLS 1.3")

// Dial opens a client lane: TCP, a Chrome ClientHello, the TLS 1.3
// handshake, and then HELLO and the first WireGuard packet in the records
// a lane opens with (see Lane.Start). It returns as soon as that first
// flight is written, without waiting for WELCOME; Welcomed reports the
// server's answer, and a lane whose login fails ends with ErrLoginFailed.
func Dial(ctx context.Context, cfg DialConfig) (*Lane, error) {
	if cfg.Carrier == Direct && (cfg.SNIMode < SNIOwn || cfg.SNIMode > SNINone) {
		return nil, fmt.Errorf("lane: SNI mode %d", cfg.SNIMode)
	}
	raw, err := dialTCP(ctx, cfg)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			raw.Close()
		}
	}()
	// Abort a WebSocket handshake that outlives ctx.
	stop := context.AfterFunc(ctx, func() { raw.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	metered := &meter{Conn: raw}
	uconn, err := handshake(ctx, metered, cfg)
	if err != nil {
		return nil, err
	}
	var conn net.Conn = uconn
	var from io.Reader // where the lane reads frames; nil means conn
	var binding []byte
	switch cfg.Carrier {
	case Direct:
		cs := uconn.ConnectionState()
		binding, err = cs.ExportKeyingMaterial(wire.ExporterLabel, []byte{}, wire.ExporterLen)
		if err != nil {
			return nil, err
		}
		if cs.NegotiatedProtocol == "h2" {
			from = &pastSettings{r: uconn}
		}
	case CDN:
		ws, key, err := clientWebSocket(uconn, cfg.ServerName, cfg.Path, cfg.UserAgent)
		if err != nil {
			return nil, err
		}
		conn, binding = ws, WebSocketBinding(key)
	default:
		return nil, fmt.Errorf("lane: carrier %d", cfg.Carrier)
	}
	if !stop() {
		return nil, ctx.Err()
	}
	raw.SetDeadline(time.Time{})

	now := time.Now
	if cfg.Now != nil {
		now = cfg.Now
	}
	h := wire.Hello{Version: wire.Version, KeyID: cfg.KeyID, SessionID: cfg.SessionID, Timestamp: uint64(now().Unix())}
	if cfg.Join {
		h.Flags |= wire.FlagJoin
	}
	if cfg.Cellular {
		h.Flags |= wire.FlagCellular
	}
	if cfg.Redundant {
		h.Flags |= wire.FlagRedundant
	}
	if cfg.Capped {
		h.Flags |= wire.FlagCapped
	}
	h.Sign(wire.LaneKey(cfg.DeviceKey, binding))
	if cfg.FirstPacket == nil && cfg.TakeFirstPacket != nil {
		cfg.FirstPacket = cfg.TakeFirstPacket()
	}
	first := wire.AppendFrame(nil, wire.TypeHello, h.AppendBody(nil))
	if len(cfg.FirstPacket) > 0 && len(cfg.FirstPacket) <= wire.MaxBodyLen {
		first = wire.AppendFrame(first, wire.TypeData, cfg.FirstPacket)
	}

	opts := cfg.Lane
	opts.Role = Client
	opts.Raw = raw
	l := New(conn, from, opts)
	l.meter = metered
	if len(cfg.FirstPacket) > 0 {
		l.dataSent.Add(uint64(len(cfg.FirstPacket)))
		l.pktsSent.Add(1)
	}
	if err := l.Start(first); err != nil {
		return nil, err
	}
	ok = true
	return l, nil
}

// pastSettings reads a direct lane's frames from a node that speaks first.
//
// Until a client logs in, the node is a web server, and a web server opens
// an HTTP/2 connection by sending its SETTINGS frame the moment the TLS
// handshake ends, before it has read anything. So that frame is on every
// connection that negotiated HTTP/2, a lane's included, and Tectonic's
// frames come after it. An HTTP/2 frame starts with its length in three
// bytes, so a SETTINGS frame starts with a zero byte, which no Tectonic
// frame does: a server that sends none is read as it always was.
//
// The frame is read past on the lane's first read, not in Dial, so Dial
// still returns without waiting for the server.
type pastSettings struct {
	r    io.Reader
	past bool
}

var errNotSettings = errors.New("lane: the server opened with an HTTP/2 frame that is not SETTINGS")

func (s *pastSettings) Read(p []byte) (int, error) {
	if s.past || len(p) == 0 {
		return s.r.Read(p)
	}
	// An HTTP/2 frame header: length (3 bytes), type, flags, stream.
	const settings, ack = 0x4, 0x1
	var hdr [9]byte
	if _, err := io.ReadFull(s.r, hdr[:1]); err != nil {
		return 0, err
	}
	s.past = true
	if hdr[0] != 0 {
		p[0] = hdr[0]
		return 1, nil
	}
	if _, err := io.ReadFull(s.r, hdr[1:]); err != nil {
		return 0, midFrame(err)
	}
	if hdr[3] != settings || hdr[4]&ack != 0 || binary.BigEndian.Uint32(hdr[5:])&0x7fffffff != 0 {
		return 0, errNotSettings
	}
	if _, err := io.CopyN(io.Discard, s.r, int64(binary.BigEndian.Uint16(hdr[1:]))); err != nil {
		return 0, midFrame(err)
	}
	return s.r.Read(p)
}

// midFrame is err for a stream that ended inside a frame.
func midFrame(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

func dialTCP(ctx context.Context, cfg DialConfig) (net.Conn, error) {
	if cfg.DialContext != nil {
		return cfg.DialContext(ctx, "tcp", cfg.Addr)
	}
	return Dialer(cfg.Control).DialContext(ctx, "tcp", cfg.Addr)
}

// Dialer opens the TCP connection under a lane, running control, if there is one, on the socket before
// it connects. Whatever opens such a connection for a DialConfig.DialContext should start from it, so
// that every lane's connection behaves alike.
func Dialer(control func(network, address string, c syscall.RawConn) error) *net.Dialer {
	d := &net.Dialer{Control: func(network, address string, c syscall.RawConn) error {
		if control != nil {
			if err := control(network, address, c); err != nil {
				return err
			}
		}
		setNotSentLowat(c, notSentLowat) // New checks it took
		return nil
	}}
	d.KeepAlive, d.KeepAliveConfig = chromeKeepAlive(runtime.GOOS)
	return d
}

// chromeKeepAlive is the TCP keep-alive Chrome gives its connections (kTCPKeepAliveSeconds in
// Chromium's net/socket): a probe after 45 s of silence and every 45 s from there, and none at all on
// Android and iOS. Go's own starts at 15 s, so a lane quiet between WireGuard's 25 s keepalives sent a
// bare probe in every gap, which Chrome never would, and on a phone each woke the radio. Nothing
// depends on it: a lane finds out by its PINGs that its path has died.
func chromeKeepAlive(goos string) (time.Duration, net.KeepAliveConfig) {
	if goos == "android" || goos == "ios" {
		return -1, net.KeepAliveConfig{}
	}
	const every = 45 * time.Second
	return 0, net.KeepAliveConfig{Enable: true, Idle: every, Interval: every, Count: -1} // the system's count
}

func handshake(ctx context.Context, raw net.Conn, cfg DialConfig) (*utls.UConn, error) {
	tc := &utls.Config{
		RootCAs:                     cfg.RootCAs,
		ClientSessionCache:          cfg.SessionCache,
		OmitEmptyPsk:                true,
		DynamicRecordSizingDisabled: true, // the shaper sizes records
	}
	h2 := true
	switch {
	case cfg.Carrier == CDN:
		// Chrome opens WebSockets on a connection that offers only
		// HTTP/1.1.
		tc.ServerName = cfg.ServerName
		tc.EncryptedClientHelloConfigList = cfg.ECHConfigList
		h2 = false
	case cfg.SNIMode == SNIOwn:
		tc.ServerName = cfg.ServerName
		if pins := cfg.OwnPins; len(pins) > 0 {
			// Runs after the usual check by name, which stays on: a chain
			// that reaches here is one the device trusts for the name.
			name := cfg.ServerName
			tc.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
				return verifyPinned(raw, check{pins: pins, name: name, verified: true})
			}
		}
	case cfg.SNIMode == SNIBorrowed:
		if cfg.ServerName == "" {
			return nil, errors.New("lane: borrowed mode needs a server name")
		}
		if len(cfg.Pins) == 0 {
			return nil, errors.New("lane: borrowed mode needs a pin")
		}
		tc.ServerName = cfg.ServerName
		tc.InsecureSkipVerify = true // replaced by the pin check below
		pins, roots, name := cfg.Pins, cfg.RootCAs, cfg.ServerName
		tc.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
			return verifyPinned(raw, check{pins: pins, roots: roots, name: name})
		}
	case cfg.SNIMode == SNINone:
		host, _, err := net.SplitHostPort(cfg.Addr)
		if err != nil {
			return nil, err
		}
		tc.InsecureSkipVerify = true // replaced by the pin or IP-certificate check below
		pins, roots := cfg.Pins, cfg.RootCAs
		ipHost := ""
		if net.ParseIP(host) != nil {
			ipHost = host
		}
		tc.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
			return verifyPinned(raw, check{pins: pins, roots: roots, name: ipHost, ipHost: ipHost})
		}
	}

	spec, err := chromeSpec(h2, !cfg.NoTrustAnchors)
	if err != nil {
		return nil, err
	}
	uconn := utls.UClient(raw, tc, utls.HelloCustom)
	if err := uconn.ApplyPreset(spec); err != nil {
		return nil, err
	}
	if err := uconn.HandshakeContext(ctx); err != nil {
		var bad *utls.CertificateVerificationError
		if errors.As(err, &bad) {
			err = fmt.Errorf("%w: %w", ErrCertificate, err)
		}
		return nil, err
	}
	if uconn.ConnectionState().Version != utls.VersionTLS13 {
		return nil, ErrNotTLS13
	}
	// Chrome's renegotiation_info extension switched the config to
	// RenegotiateOnceAsClient, and uTLS then refuses TLS exporters. TLS 1.3
	// has no renegotiation, and the ClientHello has already gone out exactly
	// as Chrome's, so turning it off now changes nothing on the wire.
	tc.Renegotiation = utls.RenegotiateNever
	return uconn, nil
}

// chromeSpec is Chrome's ClientHello with pre_shared_key added last, so a
// lane can resume TLS like a returning browser. uTLS leaves the extension out
// when there is no ticket to resume, as Chrome does. With h2 false it offers
// only HTTP/1.1, as Chrome does on a WebSocket connection.
//
// uTLS's Chrome 133 is behind the browser in two respects, either of which
// sets it apart from Chrome by JA4 alone. Chrome now opens its
// signature_algorithms list with a GREASE value and the three ML-DSA schemes
// (see chromeSigAlgs), and lists the trust anchors it knows
// (chromeTrustAnchors). cmd/wirecheck finds the next one: it compares a
// lane's ClientHello with that of the browser on the machine it runs on.
func chromeSpec(h2, trustAnchors bool) (*utls.ClientHelloSpec, error) {
	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_133)
	if err != nil {
		return nil, err
	}
	exts := make([]utls.TLSExtension, 0, len(spec.Extensions)+2)
	var greased []int // where the GREASE extensions are, which open and close Chrome's list
	for _, ext := range spec.Extensions {
		switch e := ext.(type) {
		case *utls.UtlsGREASEExtension:
			greased = append(greased, len(exts))
		case *utls.SignatureAlgorithmsExtension:
			e.SupportedSignatureAlgorithms = chromeSigAlgs()
		case *utls.ALPNExtension:
			if !h2 {
				e.AlpnProtocols = []string{"http/1.1"}
			}
		case *utls.ApplicationSettingsExtensionNew:
			if !h2 {
				continue // ALPS only accompanies h2
			}
		}
		exts = append(exts, ext)
	}
	if trustAnchors && len(greased) == 2 {
		// Chrome shuffles the extensions between the two. uTLS has shuffled the ones it knows, so this
		// one goes in at any place among them.
		at := greased[0] + 1 + mrand.IntN(greased[1]-greased[0])
		exts = slices.Insert(exts, at, utls.TLSExtension(&utls.GenericExtension{Id: extTrustAnchors, Data: chromeTrustAnchors()}))
	}
	spec.Extensions = append(exts, &utls.UtlsPreSharedKeyExtension{})
	return &spec, nil
}

// extTrustAnchors is trust_anchors (draft-ietf-tls-trust-anchor-ids), which uTLS does not know.
const extTrustAnchors = 0xca34

// chromeTrustAnchors is the body of Chrome's trust_anchors extension: the IDs of the roots in its own
// store that have one, each an object identifier under 1.3.6.1.4.1 after a byte of length. This is what
// Chrome 159 sends on Windows for a page and for a WebSocket alike. The list follows Chrome's root
// store, so it goes out of date with it; cmd/wirecheck says when, and what the new one is.
//
// The list is Chrome's, not that of the roots this device trusts. A server may pick its certificate by
// it: the node does not, but a CDN's edge can, so a CDN lane whose certificate fails is dialed again
// without the list, much as Chrome tries again with a list the server can serve.
func chromeTrustAnchors() []byte {
	var ids []byte
	add := func(authority string, roots ...string) {
		for _, root := range roots {
			id := authority + root
			ids = append(ids, byte(len(id)))
			ids = append(ids, id...)
		}
	}
	add("\x82\xdf\x13\x02", "\x01", "\x06", "\x0d", "\x0e", "\x0f", "\x12", "\x13", "\x14")
	add("\x83\x9a\x64\x8c\x9b\x2d\x01", "\x07", "\x08", "\x09", "\x0a", "\x0b", "\x0c", "\x0d", "\x12", "\x13")
	add("\xd6\x79\x09", "\x01", "\x04", "\x05", "\x06", "\x07", "\x08", "\x0a", "\x0b", "\x0c", "\x0d", "\x0f")
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(ids))), ids...)
}

// ML-DSA signature schemes (draft-ietf-tls-mldsa). Chrome offers them; a
// lane can't verify them, which does not matter, since a server signs with
// the key its certificate holds, and no public certificate holds an ML-DSA
// key yet.
const (
	sigMLDSA44 utls.SignatureScheme = 0x0904
	sigMLDSA65 utls.SignatureScheme = 0x0905
	sigMLDSA87 utls.SignatureScheme = 0x0906
)

// chromeSigAlgs is the signature_algorithms list Chrome sends (captured from
// Brave 1.99 on Chromium 157): a GREASE value, the ML-DSA schemes, then the
// eight that uTLS's Chrome 133 has. Chrome draws the GREASE value afresh for
// every connection, separately from those in the rest of the ClientHello;
// uTLS fills in the others but not this one, so it is drawn here.
func chromeSigAlgs() []utls.SignatureScheme {
	return []utls.SignatureScheme{
		utls.SignatureScheme(greaseValue()),
		sigMLDSA44, sigMLDSA65, sigMLDSA87,
		utls.ECDSAWithP256AndSHA256,
		utls.PSSWithSHA256,
		utls.PKCS1WithSHA256,
		utls.ECDSAWithP384AndSHA384,
		utls.PSSWithSHA384,
		utls.PKCS1WithSHA384,
		utls.PSSWithSHA512,
		utls.PKCS1WithSHA512,
	}
}

// greaseValue draws one of the sixteen GREASE code points (RFC 8701),
// 0x0a0a, 0x1a1a, ... 0xfafa.
func greaseValue() uint16 {
	var b [1]byte
	rand.Read(b[:])
	v := uint16(b[0]&0xf0 | 0x0a)
	return v<<8 | v
}

// ResumedTLS reports whether a lane's TLS session was resumed. It is meant
// for tests and diagnostics.
func ResumedTLS(l *Lane) bool {
	c := l.conn
	if ws, ok := c.(*wsConn); ok {
		c = ws.Conn
	}
	if u, ok := c.(*utls.UConn); ok {
		return u.HandshakeState.State13.UsingPSK
	}
	return false
}
