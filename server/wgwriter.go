package server

import (
	"errors"
	"net"
	"sync"
	"syscall"
)

const (
	// wgRunMax is the most a wgWriter gathers, in bytes: as much as one
	// segmented send carries, and room for the largest DATA frame.
	wgRunMax = 64 << 10
	// wgRunSize is the buffer a run starts with: room for what one full TLS
	// record brings, with the start of its first datagram from the record
	// before.
	wgRunSize = 18 << 10
	// segmentsMax and segmentBytesMax bound one segmented send. The kernel
	// takes 64 segments (128 since 6.9), and an IPv4 datagram's payload is
	// at most 65507 bytes before it is cut as after.
	segmentsMax     = 64
	segmentBytesMax = 65507
)

// wgWriter hands WireGuard the datagrams a session's lanes deliver. Where
// the system can cut one large datagram into many (UDP_SEGMENT, on Linux
// 4.18 and newer), the datagrams a lane receives together are gathered by
// put and sent by flush in one system call, crossing the loopback interface
// as one; WireGuard still receives each by itself. Elsewhere put sends them
// as they come.
//
// put is called under the resequencer's lock and flush outside it, so the
// session's other lanes don't wait behind the system call. Datagrams go out
// in the order they were put.
type wgWriter struct {
	write func(pkt []byte) error
	// segments sends b as datagrams of size bytes, the last one shorter if
	// need be. It is nil where the system can't.
	segments func(b []byte, size int) error

	// sending is held while a run is taken and sent, which keeps the runs
	// in order. It is never taken with mu held.
	sending sync.Mutex
	refused bool // the system wouldn't segment after all; guarded by sending

	mu  sync.Mutex
	run *wgRun // nil while nothing waits
}

// wgRun is datagrams back to back in buf, with their sizes.
type wgRun struct {
	buf   []byte
	sizes []uint16 // a DATA frame's length is 16 bits
}

// wgRuns is shared by all sessions, so an idle one holds no buffer.
var wgRuns = sync.Pool{New: func() any { return &wgRun{buf: make([]byte, 0, wgRunSize)} }}

// newSegmentWriter is segmentWriter, except in tests.
var newSegmentWriter = segmentWriter

func newWGWriter(c *net.UDPConn) *wgWriter {
	return &wgWriter{
		write:    func(pkt []byte) error { _, err := c.Write(pkt); return err },
		segments: newSegmentWriter(c),
	}
}

// put takes one datagram, which it copies. Calls are made one at a time.
func (w *wgWriter) put(pkt []byte) {
	if w.segments == nil {
		w.write(pkt)
		return
	}
	if len(pkt) == 0 {
		return // WireGuard has no such message, and a run can't be cut at it
	}
	w.mu.Lock()
	if w.run != nil && len(w.run.buf)+len(pkt) > wgRunMax {
		w.mu.Unlock()
		w.flush()
		w.mu.Lock()
	}
	if w.run == nil {
		w.run = wgRuns.Get().(*wgRun)
	}
	w.run.buf = append(w.run.buf, pkt...)
	w.run.sizes = append(w.run.sizes, uint16(len(pkt)))
	w.mu.Unlock()
}

// flush sends what has been put. When it returns, everything put before it
// was called has been sent, by this call or by another lane's.
func (w *wgWriter) flush() {
	w.sending.Lock()
	defer w.sending.Unlock()
	w.mu.Lock()
	run := w.run
	w.run = nil
	w.mu.Unlock()
	if run == nil {
		return
	}
	w.send(run)
	run.buf, run.sizes = run.buf[:0], run.sizes[:0]
	wgRuns.Put(run)
}

func (w *wgWriter) send(run *wgRun) {
	buf, sizes := run.buf, run.sizes
	for len(sizes) > 0 {
		n, bytes := 1, int(sizes[0])
		if !w.refused {
			n, bytes = segmentable(sizes)
		}
		if n == 1 || !w.sendSegments(buf[:bytes], int(sizes[0])) {
			at := 0
			for _, size := range sizes[:n] {
				w.write(buf[at : at+int(size)]) // a loss, if it fails, as it would be on any path
				at += int(size)
			}
		}
		buf, sizes = buf[bytes:], sizes[n:]
	}
}

// sendSegments reports whether it sent b, cut every size bytes. If not, the
// datagrams go one at a time: the error may be an earlier datagram's, which
// a socket reports once and in place of sending (WireGuard was away), and
// ten datagrams are too many to lose to it. Only an error that says the
// system won't segment here (EIO: the way out has no checksum offload, or
// goes through IPsec; EINVAL: a segment is larger than its MTU) stops it
// from being tried again.
func (w *wgWriter) sendSegments(b []byte, size int) bool {
	err := w.segments(b, size)
	if errors.Is(err, syscall.EIO) || errors.Is(err, syscall.EINVAL) {
		w.refused = true
	}
	return err == nil
}

// segmentable returns how many of the datagrams at the front of sizes one
// segmented send can carry, and what they come to: those of the first one's
// size, and a smaller one after them.
func segmentable(sizes []uint16) (n, bytes int) {
	n, bytes = 1, int(sizes[0])
	for n < min(len(sizes), segmentsMax) && sizes[n] <= sizes[0] && bytes+int(sizes[n]) <= segmentBytesMax {
		bytes += int(sizes[n])
		n++
		if sizes[n-1] < sizes[0] {
			break
		}
	}
	return n, bytes
}
