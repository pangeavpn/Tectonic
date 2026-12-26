package tectonic

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pangeavpn/tectonic/lane"
)

// What isCut makes of the lanes of one mode.
func TestOnlyLanesFrozenAtOneVolumeAreCut(t *testing.T) {
	now := time.Now()
	// at is a lane that logged in ago before now and was last heard from after that long.
	at := func(ago, after time.Duration, recv uint64) laneRecord {
		return laneRecord{Carried: lane.Carried{Opened: now.Add(-ago), Heard: now.Add(after - ago), Recv: recv, Sent: 4 << 10}}
	}
	frozen := func(ago, after time.Duration, recv uint64) laneRecord {
		r := at(ago, after, recv)
		r.Asked = r.Heard.Add(200 * time.Millisecond)
		return r
	}
	foundDead := func(r laneRecord) laneRecord { r.Asked = r.Heard.Add(5 * time.Second); return r }
	sent := func(r laneRecord, n uint64) laneRecord { r.Recv, r.Sent = 6<<10, n; return r }
	three := []laneRecord{
		frozen(20*time.Second, time.Second, 15<<10), frozen(14*time.Second, time.Second, 16<<10), frozen(8*time.Second, time.Second, 16<<10),
	}
	closed := at(12*time.Second, 2*time.Second, 5<<10)
	closed.closed = true
	confirmed := at(12*time.Second, 2*time.Second, 5<<10)
	confirmed.Confirmed = 80 << 10
	for _, tc := range []struct {
		name  string
		lanes []laneRecord
		want  bool
	}{
		{"three in a row", three, true},
		{"only two", three[:2], false},
		{"three that were sending", []laneRecord{sent(three[0], 30<<10), sent(three[1], 36<<10), sent(three[2], 40<<10)}, true},
		{"one got through in between", append(three[:3:3], at(12*time.Second, 2*time.Second, 90<<10)), false},
		{"one got through in between, sending", append(three[:3:3], confirmed), false},
		{"one closed in good order in between", append(three[:3:3], closed), false},
		{"one that has carried little for minutes is still up", append(three[:3:3], at(4*time.Minute, 4*time.Minute, 30<<10)), false},
		{"one is up and has shown nothing yet", append(three[:3:3], at(time.Second, time.Second, 6<<10)), true},
		{"all three in one outage", []laneRecord{
			frozen(9*time.Second, 2*time.Second, 15<<10), frozen(8*time.Second, time.Second, 16<<10), frozen(8*time.Second, 1100*time.Millisecond, 16<<10),
		}, false},
		{"at different volumes", []laneRecord{three[0], frozen(14*time.Second, time.Second, 40<<10), three[2]}, false},
		{"having carried next to nothing", []laneRecord{
			frozen(20*time.Second, time.Second, 5<<10), frozen(14*time.Second, time.Second, 5<<10), frozen(8*time.Second, time.Second, 5<<10),
		}, false},
		{"one was up for a while first", []laneRecord{three[0], three[1], frozen(12*time.Second, 5*time.Second, 16<<10)}, false},
		{"one was quiet before it was found dead", []laneRecord{three[0], foundDead(three[1]), three[2]}, false},
		{"spread over an evening", []laneRecord{frozen(time.Hour, time.Second, 16<<10), three[1], three[2]}, false},
		{"one came back to life", []laneRecord{three[0], frozen(14*time.Second, 5*time.Second, 16<<10), three[2]}, false},
	} {
		if got := isCut(tc.lanes, now); got != tc.want {
			t.Errorf("%s: cut %v, want %v", tc.name, got, tc.want)
		}
	}
}

// freezeConn is a connection the network freezes, with no reset, once it has carried so many bytes
// either way, unless its ClientHello names a domain that is let through.
type freezeConn struct {
	*fakeConn
	after  int64
	exempt string
	recv   atomic.Int64
	sent   atomic.Int64
}

func (c *freezeConn) frozen(n int64) bool {
	c.net.mu.Lock()
	i := slices.Index(c.net.conns, c.fakeConn)
	exempt := i < len(c.net.hellos) && c.net.hellos[i] == c.exempt
	c.net.mu.Unlock()
	return !exempt && n > c.after
}

func (c *freezeConn) Read(b []byte) (int, error) {
	for {
		// A packet's worth at a time: the network drops packets, not whatever was asked for at once.
		n, err := c.fakeConn.Read(b[:min(len(b), 1400)])
		if err != nil || !c.frozen(max(c.recv.Add(int64(n)), c.sent.Load())) {
			return n, err
		}
	}
}

func (c *freezeConn) Write(b []byte) (int, error) {
	if c.frozen(max(c.recv.Load(), c.sent.Add(int64(len(b))))) {
		return len(b), nil
	}
	return c.fakeConn.Write(b)
}

// packet is a WireGuard data packet of size bytes, the seq-th.
func packet(seq, size int) []byte {
	p := make([]byte, size)
	rand.Read(p)
	copy(p, []byte{4, 0, 0, 0, 1, 1, 1, 1})
	binary.LittleEndian.PutUint64(p[8:], uint64(seq))
	return p
}

// drain reads what comes back on c.
func drain(c *Conn) {
	b := make([]byte, 2048)
	for {
		if _, _, err := c.ReadFrom(b); err != nil {
			return
		}
	}
}

// Where every lane logs in and then freezes unless it names a domain on the network's list, the client
// finds its way to that name, and a later connection starts there.
func TestLanesFrozenAfterTheirLoginMoveToAnotherMode(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		after int64 // bytes
		size  int   // of each packet
		every time.Duration
		mute  bool // nothing comes back
	}{
		{"browsing", 16 << 10, 1232, 20 * time.Millisecond, false},
		{"a transfer", 20 << 10, 1420, time.Millisecond, false},
		{"an upload", 36 << 10, 1420, 2 * time.Millisecond, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newModeRig(t, nil)
			r.node.wg.mute.Store(tc.mute)
			r.cfg.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				c, err := r.net.dial(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				return &freezeConn{fakeConn: c.(*fakeConn), after: tc.after, exempt: modeBorrowed}, nil
			}
			c, err := Dial(context.Background(), r.cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			go drain(c)
			began := time.Now()
			var moved time.Duration
			for seq := 0; ; seq++ {
				if m, _ := r.modes.Mode(modeNetwork); moved == 0 && m.Mode == SNIBorrowed {
					moved = time.Since(began)
				}
				if moved > 0 && r.node.wg.bytes() > 800<<10 {
					break
				}
				if time.Since(began) > 40*time.Second {
					t.Fatalf("after 40 s: %d KB delivered, ClientHellos %q", r.node.wg.bytes()>>10, r.net.sent())
				}
				c.WriteTo(packet(seq, tc.size), nil)
				time.Sleep(tc.every)
			}
			t.Logf("on the borrowed name after %v; ClientHellos %q", moved.Round(100*time.Millisecond), r.net.sent())

			// The verdict is in the store, so another Conn does not start over with Own even if the
			// network's mode was learned again on another node.
			r.modes.SetMode(modeNetwork, Choice{Mode: SNIOwn, Cover: modeCover, At: time.Now()})
			if r.d, err = newDialer(r.cfg); err != nil {
				t.Fatal(err)
			}
			n := len(r.net.sent())
			r.mustDial()
			if got := r.net.sent()[n:]; !slices.Contains(got, modeBorrowed) || slices.Contains(got, modeCover) {
				t.Fatalf("the next Conn sent %q", got)
			}
		})
	}
}

// natConn dies silently, both ways, when the network forgets it.
type natConn struct {
	*fakeConn
	epoch *atomic.Int64
	born  int64
}

func (c *natConn) dead() bool { return c.epoch.Load() != c.born }

func (c *natConn) Read(b []byte) (int, error) {
	for {
		n, err := c.fakeConn.Read(b)
		if err != nil || !c.dead() {
			return n, err
		}
	}
}

func (c *natConn) Write(b []byte) (int, error) {
	if c.dead() {
		return len(b), nil
	}
	return c.fakeConn.Write(b)
}

// Nobody censors here: Own works, traffic is light, and every so often the network forgets all its
// connections, as a NAT does, or a phone that sleeps. The lanes die young and at much the same volume
// each time, and Own must stay the mode all the same.
func TestLanesANATForgetsAreNotCut(t *testing.T) {
	t.Parallel()
	const losses = 3
	for _, gap := range []time.Duration{6 * time.Second, 10 * time.Second} {
		t.Run(gap.String(), func(t *testing.T) {
			t.Parallel()
			r := newModeRig(t, nil)
			var epoch atomic.Int64
			r.cfg.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				c, err := r.net.dial(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				return &natConn{fakeConn: c.(*fakeConn), epoch: &epoch, born: epoch.Load()}, nil
			}
			c, err := Dial(context.Background(), r.cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			go drain(c)
			began := time.Now()
			for seq := 0; time.Since(began) < losses*gap+6*time.Second; seq++ {
				c.WriteTo(packet(seq, 1232), nil)
				time.Sleep(400 * time.Millisecond) // about 3 KB/s
				if n := epoch.Load(); n < losses && time.Since(began) > time.Duration(n+1)*gap {
					epoch.Add(1)
				}
			}
			sent := r.net.sent()
			if len(sent) < losses {
				t.Fatalf("only %d lanes opened, so this test saw no losses: %q", len(sent), sent)
			}
			for _, name := range sent {
				if name != modeCover {
					t.Fatalf("a weaker mode was tried: %q", sent)
				}
			}
			r.wantRemembered(SNIOwn)
		})
	}
}

// An app that asks for much the same every few seconds, on a network that forgets a connection as soon as
// it goes quiet: each lane carries one answer and is dead by the next question. Nobody censors here either.
func TestLanesANATForgetsBetweenPollsAreNotCut(t *testing.T) {
	t.Parallel()
	const every, polls = 10 * time.Second, 5
	r := newModeRig(t, nil)
	var epoch atomic.Int64
	r.cfg.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := r.net.dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return &natConn{fakeConn: c.(*fakeConn), epoch: &epoch, born: epoch.Load()}, nil
	}
	c, err := Dial(context.Background(), r.cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	go drain(c)
	seq := 0
	send := func(size int) {
		c.WriteTo(packet(seq, size), nil)
		seq++
	}
	for range polls {
		start := time.Now()
		for was := r.node.wg.bytes(); r.node.wg.bytes() == was; time.Sleep(time.Second) {
			send(100) // the question, asked again each second until it arrives
		}
		for range 14 { // the answer, some 17 KB
			send(1232)
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(every/2 - time.Since(start))
		epoch.Add(1)
		time.Sleep(every - time.Since(start))
	}
	sent := r.net.sent()
	if len(sent) < polls {
		t.Fatalf("only %d lanes opened, so this test saw no losses: %q", len(sent), sent)
	}
	if slices.ContainsFunc(sent, func(name string) bool { return name != modeCover }) {
		t.Fatalf("a weaker mode was tried: %q", sent)
	}
	r.wantRemembered(SNIOwn)
}

// cutHere has the dialer see enough of c's lanes freeze to judge the mode.
func (r *modeRig) cutHere(c Choice) {
	r.d.mu.Lock()
	defer r.d.mu.Unlock()
	r.d.lanes = nil
	for k := range cutLanes {
		opened := time.Now().Add(-20*time.Second + time.Duration(k)*5*time.Second)
		r.d.lanes = append(r.d.lanes, &followed{c: c, network: modeNetwork, rec: laneRecord{
			Carried: lane.Carried{Opened: opened, Heard: opened.Add(time.Second), Asked: opened.Add(time.Second), Recv: 16 << 10},
		}})
	}
	r.d.judgeLocked(c, modeNetwork)
}

// Where the other modes don't log in at all, the client goes back at once to the one whose lanes freeze,
// and does not leave it again at the next three. The two resets are no sign of a block on the address,
// which let that mode's lanes log in.
func TestACutModeIsKeptWhereNoOtherLogsIn(t *testing.T) {
	r := newModeRig(t, nil)
	r.net.rules[modeBorrowed], r.net.rules[""] = sniReset, sniReset
	r.mustDial()
	r.wantSent(modeCover)
	own := r.d.candidates()[0]
	r.cutHere(own)
	if _, err := r.dial(); err == nil {
		t.Fatal("logged in with every mode reset or left alone")
	}
	r.wantSent(modeCover, modeBorrowed, "")
	r.mustDial()
	r.cutHere(own)
	r.mustDial()
	r.wantSent(modeCover, modeBorrowed, "", modeCover, modeCover)
	r.wantRemembered(SNIOwn)
}

// The same with a CDN on offer: that carries more than lanes that freeze, for as long as it works.
func TestACutModeGivesWayToTheCDNWhereNoOtherLogsIn(t *testing.T) {
	r := newModeRig(t, func(cfg *Config) { cfg.Profile.CDN = &CDNRoute{Host: "edge.cdn.test", Path: "/"} })
	r.net.rules[modeBorrowed], r.net.rules[""] = sniReset, sniReset
	r.mustDial()
	r.cutHere(r.d.candidates()[0])
	if _, err := r.dial(); err == nil {
		t.Fatal("logged in with every mode reset or left alone")
	}
	if carrier, _ := r.d.state(); carrier != "cdn" {
		t.Fatalf("with one mode cut and the others reset, lanes go by %q", carrier)
	}
	for range directFailLimit {
		r.d.outcome(false, lane.CDN, Choice{}, modeNetwork)
	}
	r.mustDial()
	r.wantSent(modeCover, modeBorrowed, "", modeCover)
}

// A cut that has run out says nothing about a search that then fails: every mode was tried again, so two
// resets are a block on the address, and a later cut is noticed.
func TestACutThatRanOutIsForgotten(t *testing.T) {
	r := newModeRig(t, nil)
	r.net.rules[modeCover], r.net.rules[modeBorrowed], r.net.rules[""] = sniReset, sniReset, sniReset
	r.modes.(VerdictStore).SetVerdict(modeNetwork, r.d.cutVerdict(r.d.candidates()[0]), time.Now().Add(-time.Hour))
	if _, err := r.dial(); err == nil {
		t.Fatal("logged in with every mode reset")
	}
	r.wantSent(modeCover, modeBorrowed, "")
	if _, err := r.dial(); !errors.Is(err, errResidualWait) {
		t.Fatalf("dialed again: %v, want errResidualWait", err)
	}
	if until := r.d.uncut[modeNetwork]; !until.IsZero() {
		t.Fatalf("no mode is taken for cut until %v", until)
	}
}

// Where every mode's lanes are frozen, lanes go by the CDN for as long as it works, and directly again
// when it does not: a lane that freezes carries more than none. Without a CDN Own is as good as any.
func TestEveryModeCut(t *testing.T) {
	for _, cdn := range []bool{true, false} {
		r := newModeRig(t, func(cfg *Config) {
			if cdn {
				cfg.Profile.CDN = &CDNRoute{Host: "edge.cdn.test", Path: "/"}
			}
		})
		d := r.d
		for i, c := range d.candidates() {
			if got := d.candidatesOn(modeNetwork); len(got) != 3-i || got[0] != c {
				t.Fatalf("with %d modes cut the candidates are %+v", i, got)
			}
			r.cutHere(c)
		}
		if got := d.candidatesOn(modeNetwork); len(got) != 3 {
			t.Fatalf("with every mode cut the candidates are %+v, want them all", got)
		}
		if carrier, _ := d.state(); carrier != map[bool]string{true: "cdn", false: "direct"}[cdn] {
			t.Fatalf("CDN on offer %v, and lanes go by %q", cdn, carrier)
		}
		if !cdn {
			r.mustDial()
			r.mustDial()
			r.wantSent(modeCover, modeCover)
			continue
		}
		for range directFailLimit {
			d.outcome(false, lane.CDN, Choice{}, modeNetwork)
		}
		if carrier, _ := d.state(); carrier != "direct" || len(d.candidatesOn(modeNetwork)) != 3 {
			t.Fatalf("with the CDN failing too, lanes go by %q in %+v", carrier, d.candidatesOn(modeNetwork))
		}
		// And stay there: going round the modes and the CDN again would carry nothing meanwhile.
		for _, c := range d.candidates() {
			r.cutHere(c)
		}
		if carrier, _ := d.state(); carrier != "direct" || len(d.candidatesOn(modeNetwork)) != 3 {
			t.Fatalf("straight after the CDN failed, lanes go by %q in %+v", carrier, d.candidatesOn(modeNetwork))
		}
	}
}
