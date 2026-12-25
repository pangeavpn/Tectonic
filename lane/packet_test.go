package lane

import (
	"crypto/rand"
	"net"
	"runtime"
	"testing"
	"time"
)

func TestPacketBuffersAreReused(t *testing.T) {
	l, rc := laneWithSock(t, fastSock())
	pkt := make([]byte, fullSize)
	send := func(n int) {
		for i := range n {
			for !l.Send(pkt) {
				time.Sleep(time.Millisecond)
			}
			if i%32 == 31 { // keep the queue short, as a transfer does
				for l.Queued() > 0 {
					runtime.Gosched()
				}
			}
		}
		drained(t, l, rc)
	}
	send(256)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	const n = 8192
	send(n)
	runtime.ReadMemStats(&after)
	// A copy of its own would take a full-size packet 1536 bytes.
	if per := (after.TotalAlloc - before.TotalAlloc) / n; per > 768 {
		t.Fatalf("%d bytes allocated for each %d-byte packet sent", per, fullSize)
	}
}

func TestPooledBuffersAreNotStillInUse(t *testing.T) {
	// Whoever takes a buffer from the pool may write to it at once. Every
	// packet still arrives as it was sent, large ones and small, so no
	// buffer was given back before its packet had been framed.
	a, b := net.Pipe()
	l := New(a, nil, Options{Role: Server})
	far := &farEnd{t: t, conn: b, done: make(chan struct{})}
	go far.read()
	t.Cleanup(func() { l.Close(); b.Close(); <-far.done })
	if err := l.Start(nil); err != nil {
		t.Fatal(err)
	}
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			default:
			}
			p := packets.Get().(*[packetSize]byte)
			for i := range p {
				p[i] = 0xDD
			}
			packets.Put(p)
			runtime.Gosched()
		}
	}()
	defer func() { close(stop); <-stopped }()
	// Sizes in turn: a full packet, one too large for a pooled buffer.
	// None is small enough to go ahead of the others.
	for _, size := range []int{fullSize, 400, packetSize, packetSize + 1, 9000} {
		pkts := numbered(300, size)
		have := len(far.packets(0))
		for _, p := range pkts {
			for !l.Send(p) {
				time.Sleep(time.Millisecond)
			}
		}
		samePackets(t, far.packets(have + len(pkts))[have:], pkts)
	}
}

func TestCopyPacket(t *testing.T) {
	for _, n := range []int{0, 1, packetSize, packetSize + 1} {
		pkt := make([]byte, n)
		rand.Read(pkt)
		c := copyPacket(pkt)
		samePackets(t, [][]byte{c}, [][]byte{pkt})
		if n > 0 && &c[0] == &pkt[0] {
			t.Fatalf("copyPacket(%d bytes) returned the packet itself", n)
		}
		freePacket(c)
	}
	// A buffer of any other size stays out of the pool.
	freePacket(make([]byte, packetSize-1))
	freePacket(nil)
}

func TestIdleLaneHoldsLittleMemory(t *testing.T) {
	// A node keeps the buffers of every lane of every session for as long
	// as the lane lives, and most lanes are idle. A lane reads into 128 KB;
	// what it writes from is a record and a packet, not a record and the
	// largest frame there can be, which is four times as much.
	heap := func() uint64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.GC() // the pools give up what they hold in two
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	const n = 32
	before := heap()
	for range n {
		laneWithSock(t, fastSock())
	}
	if per := int(heap()-before) / n; per > 180<<10 {
		t.Fatalf("an idle lane holds %d KB", per>>10)
	}
}
