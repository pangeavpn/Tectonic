package server

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"
)

// wgSocket stands in for the socket to WireGuard. It keeps each datagram
// that goes out, and how many went in each call.
type wgSocket struct {
	mu    sync.Mutex
	err   error // what a segmented send returns, in place of sending
	pkts  [][]byte
	calls []int
}

func (s *wgSocket) writer() *wgWriter {
	return &wgWriter{write: s.write, segments: s.segments}
}

func (s *wgSocket) write(pkt []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pkts = append(s.pkts, bytes.Clone(pkt))
	s.calls = append(s.calls, 1)
	return nil
}

func (s *wgSocket) segments(b []byte, size int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		s.calls = append(s.calls, -1)
		return s.err
	}
	n := 0
	for seg := range slices.Chunk(b, size) {
		s.pkts = append(s.pkts, bytes.Clone(seg))
		n++
	}
	if n > 64 || len(b) > 65507 {
		return syscall.EINVAL // as the kernel says
	}
	s.calls = append(s.calls, n)
	return nil
}

func (s *wgSocket) check(t *testing.T, sizes, calls []int) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.pkts) != len(sizes) {
		t.Fatalf("%d datagrams went out of %d", len(s.pkts), len(sizes))
	}
	for i, n := range sizes {
		if !bytes.Equal(s.pkts[i], numbered(i, n)) {
			t.Fatalf("datagram %d, of %d bytes, went out wrong or out of turn", i, n)
		}
	}
	if calls != nil && !slices.Equal(s.calls, calls) {
		t.Fatalf("sent in calls of %v, want %v", s.calls, calls)
	}
}

// numbered is a datagram of size bytes that differs from every other one.
func numbered(n, size int) []byte {
	p := make([]byte, size)
	for i := range p {
		p[i] = byte(n + i + n>>8)
	}
	return p
}

func repeat(n, size int) []int { return slices.Repeat([]int{size}, n) }

func putAll(w *wgWriter, sizes []int) {
	for i, n := range sizes {
		w.put(numbered(i, n))
	}
}

func TestWGWriterSendsABurstTogether(t *testing.T) {
	for _, tc := range []struct {
		name         string
		sizes, calls []int
	}{
		{"one", []int{1412}, []int{1}},
		{"equal", repeat(11, 1412), []int{11}},
		{"a shorter one ends a send", []int{1412, 1412, 700, 1412, 1412}, []int{3, 2}},
		{"a longer one starts another", []int{96, 96, 1412, 1412, 9000}, []int{2, 2, 1}},
		{"64 segments at most", repeat(130, 100), []int{64, 64, 2}},
		{"one run's bytes at most", repeat(9, 9000), []int{7, 2}},
		{"one datagram's bytes at most", repeat(4, 16383), []int{3, 1}}, // 65532 bytes, all in one run
		{"the largest frame", []int{65535, 1412, 1412}, []int{1, 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var s wgSocket
			w := s.writer()
			putAll(w, tc.sizes)
			w.flush()
			w.flush() // nothing is left
			s.check(t, tc.sizes, tc.calls)
		})
	}
}

// What is gathered is bounded, however much comes before the burst ends.
func TestWGWriterBoundsWhatItGathers(t *testing.T) {
	var s wgSocket
	w := s.writer()
	sizes := repeat(1000, 1412)
	for i, n := range sizes {
		w.put(numbered(i, n))
		if got := len(w.run.buf); got > wgRunMax {
			t.Fatalf("gathered %d bytes", got)
		}
	}
	w.flush()
	s.check(t, sizes, nil)
}

// An error from an earlier datagram, or one that will pass, costs none of
// these and leaves the next burst to be sent together. One that says the
// system can't is believed.
func TestWGWriterFallsBackToSingleDatagrams(t *testing.T) {
	for _, tc := range []struct {
		err   syscall.Errno
		again bool
	}{
		{syscall.ECONNREFUSED, true},
		{syscall.ENOBUFS, true},
		{syscall.EPERM, true},
		{syscall.EIO, false},
		{syscall.EINVAL, false},
	} {
		t.Run(tc.err.Error(), func(t *testing.T) {
			s := wgSocket{err: &net.OpError{Op: "write", Err: tc.err}}
			w := s.writer()
			sizes := []int{1412, 1412, 700}
			putAll(w, sizes)
			w.flush()
			s.check(t, sizes, []int{-1, 1, 1, 1})
			s.err, s.pkts, s.calls = nil, nil, nil
			putAll(w, sizes)
			w.flush()
			want := []int{1, 1, 1}
			if tc.again {
				want = []int{3}
			}
			s.check(t, sizes, want)
		})
	}
}

// Without segmented sends there is nothing to gather for: each datagram
// goes out as it comes.
func TestWGWriterWithoutSegmentsHoldsNothing(t *testing.T) {
	var s wgSocket
	w := &wgWriter{write: s.write}
	sizes := []int{1412, 1412, 96}
	putAll(w, sizes)
	s.check(t, sizes, []int{1, 1, 1})
	w.flush()
	s.check(t, sizes, []int{1, 1, 1})
}

// Lanes that end their bursts together leave nothing behind, and nothing
// goes out ahead of what was put before it.
func TestWGWriterKeepsOrderBetweenLanes(t *testing.T) {
	var out []uint32
	send := func(b []byte, size int) error {
		for seg := range slices.Chunk(b, size) {
			out = append(out, binary.BigEndian.Uint32(seg)) // sends never overlap
		}
		return nil
	}
	w := &wgWriter{write: func(b []byte) error { return send(b, len(b)) }, segments: send}
	const lanes, bursts, burst = 6, 2000, 11
	var wg sync.WaitGroup
	var mu sync.Mutex // the resequencer's lock
	next := uint32(0)
	for range lanes {
		wg.Go(func() {
			p := make([]byte, 1412)
			for range bursts {
				for range burst {
					mu.Lock()
					binary.BigEndian.PutUint32(p, next)
					next++
					w.put(p)
					mu.Unlock()
				}
				w.flush()
			}
		})
	}
	wg.Wait()
	if len(out) != lanes*bursts*burst {
		t.Fatalf("%d of %d datagrams went out", len(out), lanes*bursts*burst)
	}
	for i, n := range out {
		if n != uint32(i) {
			t.Fatalf("datagram %d went out in place of %d", n, i)
		}
	}
}

// A lane's burst reaches WireGuard in fewer calls than it has datagrams,
// and the last of it does not wait for more to arrive.
func TestUplinkBurstsGoToWireGuardTogether(t *testing.T) {
	var s wgSocket
	newSegmentWriter = func(c *net.UDPConn) func([]byte, int) error {
		return func(b []byte, size int) error {
			for seg := range slices.Chunk(b, size) {
				c.Write(seg)
			}
			return s.segments(b, size)
		}
	}
	t.Cleanup(func() { newSegmentWriter = segmentWriter })
	ts := newTestServer(t, nil)
	c := dial(t, ts.dialCfg(t))
	c.welcome(t)
	for range 20 {
		// Fewer than the default buffer of a UDP socket holds.
		const count = 30
		for i := range count {
			if !c.l.Send(numbered(i, 1412)) {
				t.Fatalf("the lane did not take datagram %d", i)
			}
		}
		for i := range count {
			if got := c.recv(t); !bytes.Equal(got, append([]byte("echo:"), numbered(i, 1412)...)) {
				t.Fatalf("datagram %d did not come back", i)
			}
		}
		s.mu.Lock()
		together := len(s.pkts)
		s.mu.Unlock()
		if together > 0 {
			return
		}
	}
	t.Fatal("no two datagrams ever went out together")
}

// BenchmarkToWireGuard is the cost of handing the node's WireGuard one full
// datagram, alone and in the bursts a full TLS record brings.
func BenchmarkToWireGuard(b *testing.B) {
	for _, burst := range []int{1, 2, 11, 44} {
		for _, how := range []string{"each", "together"} {
			b.Run(fmt.Sprintf("burst=%d/%s", burst, how), func(b *testing.B) {
				tx, rx := udpPair(b)
				go func() {
					buf := make([]byte, 65535)
					for {
						if _, err := rx.Read(buf); errors.Is(err, net.ErrClosed) {
							return
						}
					}
				}()
				w := newWGWriter(tx)
				if how == "each" {
					w.segments = nil
				} else if w.segments == nil {
					b.Skip("no segmented sends on this system")
				}
				pkt := numbered(0, 1412)
				b.SetBytes(int64(len(pkt)))
				for i := range b.N {
					w.put(pkt)
					if i%burst == burst-1 {
						w.flush()
					}
				}
			})
		}
	}
}

// udpPair is a session's socket to WireGuard, and WireGuard's.
func udpPair(t testing.TB) (tx, rx *net.UDPConn) {
	t.Helper()
	rx, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rx.Close() })
	rx.SetReadBuffer(1 << 20)
	tx, err = net.DialUDP("udp", nil, rx.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tx.Close() })
	return tx, rx
}

// However a burst goes out, a real socket receives the datagrams it was
// made of: each whole, and in order.
func TestWGWriterOverASocket(t *testing.T) {
	tx, rx := udpPair(t)
	w := newWGWriter(tx)
	sizes := slices.Concat(repeat(3, 1412), []int{700, 1412, 96, 96, 1412, 9000, 9000, 148, 1, 32, 32}, repeat(70, 1000))
	putAll(w, sizes)
	w.flush()
	buf := make([]byte, 65535)
	rx.SetReadDeadline(time.Now().Add(5 * time.Second))
	for i, size := range sizes {
		n, err := rx.Read(buf)
		if err != nil {
			t.Fatalf("datagram %d of %d: %v", i, len(sizes), err)
		}
		if !bytes.Equal(buf[:n], numbered(i, size)) {
			t.Fatalf("datagram %d is %d bytes, not the %d put, or is altered", i, n, size)
		}
	}
}
