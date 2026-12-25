//go:build linux

package server

import (
	"bytes"
	"errors"
	"net"
	"syscall"
	"testing"
	"time"
)

// The kernel cuts a segmented send into the datagrams it was made of, over
// IPv4 and IPv6, for a receiver that did not ask for anything else, as
// WireGuard in the kernel doesn't.
func TestSegmentWriter(t *testing.T) {
	for _, ip := range []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback} {
		t.Run(ip.String(), func(t *testing.T) {
			rx, err := net.ListenUDP("udp", &net.UDPAddr{IP: ip})
			if err != nil {
				t.Skip(err)
			}
			defer rx.Close()
			tx, err := net.DialUDP("udp", nil, rx.LocalAddr().(*net.UDPAddr))
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Close()
			send := segmentWriter(tx)
			if send == nil {
				t.Skip("this kernel has no UDP_SEGMENT")
			}
			buf := make([]byte, 65535)
			rx.SetReadDeadline(time.Now().Add(5 * time.Second))
			for _, tc := range []struct{ size, total int }{
				{1412, 11 * 1412},
				{1412, 3*1412 + 500},
				{32, 64 * 32},
				{9000, 7 * 9000},
			} {
				b := numbered(tc.size, tc.total)
				if err := send(b, tc.size); err != nil {
					t.Fatalf("%d bytes in segments of %d: %v", tc.total, tc.size, err)
				}
				for len(b) > 0 {
					want := b[:min(tc.size, len(b))]
					n, err := rx.Read(buf)
					if err != nil {
						t.Fatal(err)
					}
					if !bytes.Equal(buf[:n], want) {
						t.Fatalf("a segment of %d bytes arrived as %d", len(want), n)
					}
					b = b[len(want):]
				}
			}
		})
	}
}

// While WireGuard is away the socket refuses sends, and once it is back
// bursts go out together as before.
func TestWGWriterSurvivesWireGuardRestarting(t *testing.T) {
	tx, rx := udpPair(t)
	w := newWGWriter(tx)
	if w.segments == nil {
		t.Skip("this kernel has no UDP_SEGMENT")
	}
	addr := rx.LocalAddr().(*net.UDPAddr)
	rx.Close()
	refused := false
	for range 20 {
		if _, err := tx.Write([]byte("anyone?")); errors.Is(err, syscall.ECONNREFUSED) {
			refused = true
			break
		}
		time.Sleep(time.Millisecond)
	}
	if !refused {
		t.Fatal("the socket never refused")
	}
	tx.Write([]byte("anyone?")) // leaves another refusal for the burst to find
	putAll(w, repeat(5, 1412))
	w.flush()
	rx, err := net.ListenUDP("udp", addr)
	if err != nil {
		t.Skip(err)
	}
	defer rx.Close()
	if w.refused {
		t.Fatal("a refused datagram ended segmented sends")
	}
	// The refusal of the last datagram sent before WireGuard was back may
	// still be waiting to be reported; the burst goes out in spite of it.
	putAll(w, repeat(5, 1412))
	w.flush()
	buf := make([]byte, 65535)
	rx.SetReadDeadline(time.Now().Add(5 * time.Second))
	for i := range 4 { // the first may be lost to the refusal
		if n, err := rx.Read(buf); err != nil || n != 1412 {
			t.Fatalf("datagram %d: %d bytes, %v", i, n, err)
		}
	}
	if w.refused {
		t.Fatal("a refused datagram ended segmented sends")
	}
}
