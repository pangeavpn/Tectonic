package tectonic

import (
	"slices"
	"time"

	"github.com/pangeavpn/tectonic/lane"
)

// Some networks let a lane log in and then freeze it, with no reset, once it has carried a set number
// of bytes. Russia's TSPU has been reported since 2025 to do so to TLS connections to foreign hosting
// companies, after 14 to 25 KB or some 25 packets, unless their server name is on its list. There a
// login says nothing about whether a mode works: a client that went by logins alone stayed on Own, opened
// lane after lane that froze, and tried neither the borrowed name nor the CDN.
//
// So the dialer follows direct lanes after their login, and takes a mode for cut when cutLanes of its
// lanes in a row have stalled young and at about the same volume, with none that did well in between.
// Lanes die young without a censor too: a NAT forgets them, a phone sleeps, a train enters a tunnel.
// Taking those for a cut would cost a user the best disguise for hours, so each of the constants below
// is set to let a cut pass for bad luck rather than the reverse.
const (
	// cutLanes is how many lanes must stall in a row, all within cutWindow.
	cutLanes  = 3
	cutWindow = 2 * time.Minute
	// cutMin and cutMax are how much a lane has carried when it is frozen, TLS and all. A lane that got
	// further, either way, was let through.
	cutMin = 12 << 10
	cutMax = 64 << 10
	// cutWithin is how soon after its login a lane is frozen. A cut comes after so many bytes, and a
	// lane in use carries them in a second or two; what comes after so much time is not a cut. It is
	// also how soon after a lane was last heard it must have sent what nothing answered: a lane that was
	// quiet for longer, and then turned out to be dead, may have been forgotten by a NAT meanwhile.
	cutWithin = 3 * time.Second
	// cutFor is how long a mode that is cut is left alone, as a blocked cover domain is.
	cutFor = ownBlockedFor
	// uncutFor is how long no mode is taken for cut on a network where the client found nothing better
	// than one that is (see backToCutLocked).
	uncutFor = time.Hour
)

// laneRecord is what became of a direct lane that logged in.
type laneRecord struct {
	lane.Carried
	closed bool // both ends closed it in good order
}

// wentWell reports whether the lane is one no network was cutting: it got past cutMax, closed in good
// order, or lived for longer than cutWindow.
func (r laneRecord) wentWell() bool {
	return r.Recv > cutMax || r.Confirmed > cutMax || r.closed || r.Heard.Sub(r.Opened) > cutWindow
}

// wasCut reports whether the lane ended as a cut one does: it stalled young, and in use. A lane that has
// been heard from since it stalled is too old by then to count.
func (r laneRecord) wasCut() bool {
	return !r.Asked.IsZero() && !r.wentWell() && r.volume() >= cutMin &&
		r.Heard.Sub(r.Opened) <= cutWithin && r.Asked.Sub(r.Heard) <= cutWithin
}

// volume is how much the lane had carried: what it received, or on a lane that was mostly sending,
// what it sent.
func (r laneRecord) volume() uint64 {
	if r.Recv >= cutMin {
		return r.Recv
	}
	return r.Sent
}

// isCut reports whether lanes, which are of one mode on one network, show it to be cut as of now.
func isCut(lanes []laneRecord, now time.Time) bool {
	lanes = slices.Clone(lanes)
	slices.SortFunc(lanes, func(a, b laneRecord) int { return a.Heard.Compare(b.Heard) })
	var run []laneRecord
	for _, r := range lanes {
		switch {
		case now.Sub(r.Heard) > cutWindow:
		case r.wentWell():
			run = run[:0]
		case !r.wasCut():
		case len(run) > 0 && r.Opened.Before(run[len(run)-1].Heard):
			// It was up when the last one died, so one outage may have taken both. A lane that logs in
			// after another froze shows that the path was there all along.
		default:
			if !alike(append(run, r)) {
				run = run[:0]
			}
			run = append(run, r)
		}
	}
	return len(run) >= cutLanes
}

// alike reports whether lanes were cut at about the same volume.
func alike(lanes []laneRecord) bool {
	least, most := lanes[0].volume(), lanes[0].volume()
	for _, r := range lanes {
		least, most = min(least, r.volume()), max(most, r.volume())
	}
	return most <= least*3/2
}

// followed is a direct lane whose login worked, and the mode and network it worked in.
type followed struct {
	c       Choice
	network string
	l       *lane.Lane // nil once it has ended, and rec is then final
	rec     laneRecord
}

func (f *followed) record() laneRecord {
	r := f.rec
	if f.l != nil {
		r.Carried = f.l.Carried()
	}
	return r
}

// follow watches a direct lane from its login to its end, for signs that its mode is cut. It sleeps
// until the lane stalls or ends, so an idle one costs nothing.
func (d *dialer) follow(l *lane.Lane, c Choice, network string) {
	if d.cfg.SNIMode != SNIAuto {
		return // there is no other mode to turn to
	}
	f := &followed{c: c, network: network, l: l}
	d.mu.Lock()
	d.lanes = append(d.lanes, f)
	d.mu.Unlock()
	select {
	case <-l.Stalled():
		d.mu.Lock()
		d.judgeLocked(c, network)
		d.mu.Unlock()
		<-l.Done()
	case <-l.Done():
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	f.rec = f.record()
	// A frozen lane that is retired ends without an error as well, once it has waited for the node's
	// side to close for as long as a lane does.
	f.rec.closed = l.Err() == nil && now.Sub(f.rec.Heard) < lane.DefaultLinger
	f.l = nil
	d.lanes = slices.DeleteFunc(d.lanes, func(f *followed) bool {
		return f.l == nil && now.Sub(f.rec.Heard) > cutWindow
	})
}

// judgeLocked leaves a mode alone on network if its lanes are being cut there. d.mu must be held.
func (d *dialer) judgeLocked(c Choice, network string) {
	now := time.Now()
	if network != d.network || now.Before(d.uncut[network]) || d.isCutLocked(c, network, now) {
		return
	}
	var lanes []laneRecord
	for _, f := range d.lanes {
		if f.network == network && f.c.Mode == c.Mode && f.c.Name == c.Name {
			lanes = append(lanes, f.record())
		}
	}
	if !isCut(lanes, now) {
		return
	}
	key := d.cutVerdict(c)
	if d.cut[key] == nil {
		d.cut[key] = map[string]time.Time{}
	}
	d.rememberLocked(d.cut[key], network, key, now.Add(cutFor))
	if m, ok := d.modes.Mode(network); ok && m.Mode == c.Mode {
		d.modes.ForgetMode(network)
	}
	d.log.Info("lanes log in here and are then frozen; leaving this SNI mode alone for a while",
		"mode", c.label(), "network", network, "for", cutFor)
}

// isCutLocked reports whether c is being left alone on network because its lanes are cut there. d.mu
// must be held.
func (d *dialer) isCutLocked(c Choice, network string, now time.Time) bool {
	d.learnLocked(network)
	return now.Before(d.cut[d.cutVerdict(c)][network])
}

// uncutLocked returns those of cands whose lanes are not cut on network, or nil if all are. d.mu must
// be held.
func (d *dialer) uncutLocked(cands []Choice, network string) []Choice {
	now := time.Now()
	var out []Choice
	for _, c := range cands {
		if !d.isCutLocked(c, network, now) {
			out = append(out, c)
		}
	}
	return out
}

// anyCutLocked reports whether a mode is being left alone on network because its lanes are cut there.
// d.mu must be held.
func (d *dialer) anyCutLocked(network string) bool {
	now := time.Now()
	for _, c := range d.candidates() {
		if d.isCutLocked(c, network, now) {
			return true
		}
	}
	return false
}

// backToCutLocked puts the modes that are cut on network back on offer, if any are, once the client has
// found nothing better: a lane that freezes carries more than none. Looking for something better again
// soon would only keep the client from using them, so no mode is taken for cut there for uncutFor.
// d.mu must be held.
func (d *dialer) backToCutLocked(network string) {
	if !d.anyCutLocked(network) {
		return
	}
	for key, m := range d.cut {
		if !m[network].IsZero() {
			d.rememberLocked(m, network, key, time.Time{})
		}
	}
	d.rememberLocked(d.uncut, network, d.uncutVerdict(), time.Now().Add(uncutFor))
	d.log.Info("nothing better works here; going back to the SNI modes whose lanes are frozen", "network", network)
}
