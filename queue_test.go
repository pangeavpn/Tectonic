package tectonic

import (
	"encoding/binary"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func batchBufs(n int) ([][]byte, []int) {
	bufs := make([][]byte, n)
	for i := range bufs {
		bufs[i] = make([]byte, 2048)
	}
	return bufs, make([]int, n)
}

func waiting(q *recvQueue) bool {
	select {
	case <-q.ready:
		return true
	default:
		return false
	}
}

// Every datagram put comes out once, unaltered and in order, however the
// reader and the queue keep pace.
func TestRecvQueueKeepsOrder(t *testing.T) {
	q := newRecvQueue()
	next, put := uint32(0), uint32(0)
	add := func(n int) {
		for range n {
			p := make([]byte, 4+put%1500)
			binary.BigEndian.PutUint32(p, put)
			q.put(p)
			put++
		}
	}
	check := func(b []byte, size int) {
		t.Helper()
		if binary.BigEndian.Uint32(b) != next || size != int(4+next%1500) {
			t.Fatalf("datagram %d came out as %d, %d bytes", next, binary.BigEndian.Uint32(b), size)
		}
		next++
	}
	take := func(n int) {
		t.Helper()
		if !waiting(q) {
			t.Fatalf("nothing announced with %d waiting", put-next)
		}
		bufs, sizes := batchBufs(n)
		got := q.take(bufs, sizes)
		if want := min(n, int(put-next), bindBatch); got != want {
			t.Fatalf("took %d of %d, want %d", got, put-next, want)
		}
		for i := range got {
			check(bufs[i], sizes[i])
		}
	}
	one := make([]byte, 2048)
	takeOne := func() {
		t.Helper()
		if !waiting(q) {
			t.Fatalf("nothing announced with %d waiting", put-next)
		}
		n, ok := q.takeOne(one)
		if !ok {
			t.Fatalf("took nothing with %d waiting", put-next)
		}
		check(one, n)
	}
	for range 50 { // a queue that never empties
		add(30)
		take(28)
		takeOne()
	}
	for next < put {
		take(bindBatch + 1)
	}
	if _, ok := q.takeOne(one); ok {
		t.Fatal("took a datagram from an empty queue")
	}
	if waiting(q) {
		t.Fatal("an empty queue announced")
	}
	add(5000)
	for next < put {
		take(bindBatch)
	}
	add(3000)
	for next < put {
		takeOne()
	}
	if waiting(q) {
		t.Fatal("an empty queue announced")
	}
	add(1)
	take(1)
}

// The queue takes the largest burst the pool can hand on, and drops what
// comes past that.
func TestRecvQueueDropsWhenFull(t *testing.T) {
	q := newRecvQueue()
	for i := range recvBuffer + 10 {
		q.put([]byte{byte(i), byte(i >> 8)})
	}
	bufs, sizes := batchBufs(bindBatch)
	got := 0
	for waiting(q) {
		n := q.take(bufs, sizes)
		for i := range n {
			if bufs[i][0] != byte(got) || bufs[i][1] != byte(got>>8) {
				t.Fatalf("datagram %d is another's", got)
			}
			got++
		}
	}
	if got != recvBuffer {
		t.Fatalf("%d datagrams came out, want %d", got, recvBuffer)
	}
}

// A queue holds little while it is empty, before a burst and after one.
func TestRecvQueueIsSmallWhenEmpty(t *testing.T) {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	q := newRecvQueue()
	runtime.ReadMemStats(&after)
	if n := after.TotalAlloc - before.TotalAlloc; n > 64<<10 {
		t.Fatalf("a new queue takes %d bytes", n)
	}
	for range recvBuffer {
		q.put(nil)
	}
	bufs, sizes := batchBufs(bindBatch)
	for waiting(q) {
		q.take(bufs, sizes)
	}
	if n := cap(q.q); n > recvQueueKeep {
		t.Fatalf("an empty queue keeps room for %d datagrams", n)
	}
}

// Readers that share a queue leave nothing in it: each one that takes a part
// wakes another for the rest.
func TestRecvQueueStrandsNothing(t *testing.T) {
	q := newRecvQueue()
	const lanes, each = 3, 5000
	var got atomic.Int32
	done := make(chan struct{})
	var readers, writers sync.WaitGroup
	for _, batch := range []int{1, 7, bindBatch} {
		readers.Go(func() {
			bufs, sizes := batchBufs(batch)
			take := func() int { return q.take(bufs, sizes) }
			if batch == 1 {
				take = func() int {
					if _, ok := q.takeOne(bufs[0]); ok {
						return 1
					}
					return 0
				}
			}
			for {
				select {
				case <-q.ready:
					if n := take(); n > 0 && got.Add(int32(n)) == lanes*each {
						close(done)
					}
				case <-done:
					return
				case <-time.After(5 * time.Second):
					return
				}
			}
		})
	}
	for range lanes {
		writers.Go(func() {
			for range each {
				q.put(make([]byte, 100))
			}
		})
	}
	writers.Wait()
	readers.Wait()
	if n := got.Load(); n != lanes*each {
		t.Fatalf("%d of %d datagrams came out", n, lanes*each)
	}
}
