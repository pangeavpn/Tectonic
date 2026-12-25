package tectonic

import "sync"

// recvQueueKeep is the longest queue whose memory is kept once it is empty.
const recvQueueKeep = 1024

// recvQueue holds the datagrams from the node until something reads them. It
// is as large as what waits in it: a channel with room for recvBuffer of
// them is 400 KB for every connection, idle ones too, where a phone gives a
// VPN little memory.
type recvQueue struct {
	// ready holds a token while datagrams wait. Whoever takes it calls take
	// or takeOne.
	ready chan struct{}

	mu   sync.Mutex
	q    [][]byte // q[head:] waits
	head int
	bufs sync.Pool
}

func newRecvQueue() *recvQueue {
	return &recvQueue{
		ready: make(chan struct{}, 1),
		bufs:  sync.Pool{New: func() any { return make([]byte, 0, 2048) }},
	}
}

// put adds a copy of pkt, or drops it, as UDP would, if the reader has
// fallen recvBuffer datagrams behind.
func (r *recvQueue) put(pkt []byte) {
	r.mu.Lock()
	if len(r.q)-r.head >= recvBuffer {
		r.mu.Unlock()
		return
	}
	if len(r.q) == cap(r.q) && r.head > len(r.q)/2 {
		// Use the room at the front rather than grow.
		n := copy(r.q, r.q[r.head:])
		clear(r.q[n:])
		r.q, r.head = r.q[:n], 0
	}
	r.q = append(r.q, append(r.bufs.Get().([]byte)[:0], pkt...))
	r.mu.Unlock()
	r.signal()
}

func (r *recvQueue) signal() {
	select {
	case r.ready <- struct{}{}:
	default:
	}
}

// take copies the datagrams that have waited longest into bufs and their
// lengths into sizes, and returns how many. There may be none: another
// reader can have had them.
func (r *recvQueue) take(bufs [][]byte, sizes []int) int {
	var taken [bindBatch][]byte
	r.mu.Lock()
	n := copy(taken[:min(len(bufs), len(taken))], r.q[r.head:])
	more := r.advance(n)
	r.mu.Unlock()
	if more {
		r.signal()
	}
	for i, b := range taken[:n] {
		sizes[i] = copy(bufs[i], b)
		r.bufs.Put(b[:0])
	}
	return n
}

// takeOne is take for a reader that wants a single datagram, without the
// cost of room for a batch.
func (r *recvQueue) takeOne(p []byte) (n int, ok bool) {
	r.mu.Lock()
	if r.head == len(r.q) {
		r.mu.Unlock()
		return 0, false
	}
	b := r.q[r.head]
	more := r.advance(1)
	r.mu.Unlock()
	if more {
		r.signal()
	}
	n = copy(p, b)
	r.bufs.Put(b[:0])
	return n, true
}

// advance forgets the n datagrams at the front and reports whether any wait
// behind them. The caller holds mu.
func (r *recvQueue) advance(n int) (more bool) {
	clear(r.q[r.head : r.head+n])
	r.head += n
	if r.head < len(r.q) {
		return true
	}
	r.q, r.head = r.q[:0], 0
	if cap(r.q) > recvQueueKeep {
		r.q = nil
	}
	return false
}
