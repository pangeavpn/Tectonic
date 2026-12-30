//go:build linux

package knet

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pangeavpn/tectonic/bench/link"
)

// The tests need their own namespaces, so the test binary re-executes
// itself in them. If that or New is impossible here, every test skips.
var (
	topo    *Topology
	topoErr error
)

func TestMain(m *testing.M) {
	code, ran, err := Reexec()
	if ran {
		os.Exit(code)
	}
	if err != nil {
		topoErr = err
	} else {
		topo, topoErr = New()
	}
	code = m.Run()
	if topo != nil {
		topo.Close()
	}
	os.Exit(code)
}

func setup(t *testing.T, cfg link.Config) *Topology {
	t.Helper()
	if topoErr != nil {
		t.Skipf("no kernel path here: %v", topoErr)
	}
	if err := topo.Configure(cfg); err != nil {
		t.Fatal(err)
	}
	return topo
}

func pair(t *testing.T, tp *Topology, port uint16) (client, server net.Conn) {
	t.Helper()
	ln, err := tp.Server().ListenTCP(port)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ch := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		ch <- c
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err = tp.Client().DialTCP(ctx, netip.AddrPortFrom(ServerAddr, port))
	if err != nil {
		t.Fatal(err)
	}
	server = <-ch
	if server == nil {
		t.Fatal("accept failed")
	}
	t.Cleanup(func() { client.Close(); server.Close() })
	return client, server
}

func TestRTT(t *testing.T) {
	tp := setup(t, link.Config{RTT: 80 * time.Millisecond})
	ln, err := tp.Server().ListenTCP(1000)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	t0 := time.Now()
	c, err := tp.Client().DialTCP(context.Background(), netip.AddrPortFrom(ServerAddr, 1000))
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if d := time.Since(t0); d < 80*time.Millisecond || d > 95*time.Millisecond {
		t.Fatalf("connect took %v on an 80 ms path", d)
	}
}

// download pushes data server→client for d and returns goodput in bit/s.
func download(t *testing.T, client, server net.Conn, warm, d time.Duration) float64 {
	t.Helper()
	go func() {
		buf := make([]byte, 64<<10)
		for {
			if _, err := server.Write(buf); err != nil {
				return
			}
		}
	}()
	buf := make([]byte, 64<<10)
	var n int64
	start := time.Now()
	client.SetReadDeadline(start.Add(warm + d))
	var measureFrom time.Time
	for {
		m, err := client.Read(buf)
		if time.Since(start) >= warm {
			if measureFrom.IsZero() {
				measureFrom = time.Now()
			}
			n += int64(m)
		}
		if err != nil {
			break
		}
	}
	return float64(n) * 8 / time.Since(measureFrom).Seconds()
}

func TestBandwidth(t *testing.T) {
	tp := setup(t, link.Config{Bandwidth: 50e6, RTT: 20 * time.Millisecond})
	c, s := pair(t, tp, 1001)
	bps := download(t, c, s, 2*time.Second, 3*time.Second)
	t.Logf("one TCP flow: %.1f Mbit/s on a 50 Mbit/s path", bps/1e6)
	// Goodput is the rate less Ethernet, IP and TCP headers (~5%).
	if bps < 0.88*50e6 || bps > 50e6 {
		t.Fatalf("goodput %.1f Mbit/s, want 44–50", bps/1e6)
	}
	up, down := tp.Stats()
	if down.Packets == 0 || up.Packets == 0 || down.Bytes < down.Packets*1000 {
		t.Fatalf("stats look wrong: up %+v down %+v", up, down)
	}
}

func TestPerConnCap(t *testing.T) {
	tp := setup(t, link.Config{Bandwidth: 100e6, RTT: 20 * time.Millisecond, PerConnRate: 4e6})
	c1, s1 := pair(t, tp, 1002)
	c2, s2 := pair(t, tp, 1003)
	res := make(chan float64, 2)
	go func() { res <- download(t, c1, s1, time.Second, 3*time.Second) }()
	go func() { res <- download(t, c2, s2, time.Second, 3*time.Second) }()
	for range 2 {
		bps := <-res
		t.Logf("capped flow: %.2f Mbit/s", bps/1e6)
		if bps < 3.2e6 || bps > 4.1e6 {
			t.Fatalf("a flow capped at 4 Mbit/s got %.2f Mbit/s", bps/1e6)
		}
	}
}

func TestLoss(t *testing.T) {
	tp := setup(t, link.Config{Loss: 0.05, Seed: 1})
	pc, err := tp.Server().ListenUDP(1004)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	c, err := tp.Client().DialUDP(netip.AddrPortFrom(ServerAddr, 1004))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	const n = 4000
	done := make(chan int)
	go func() { // read as they arrive, or the socket buffer drops them
		got := 0
		buf := make([]byte, 200)
		for {
			pc.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			if _, _, err := pc.ReadFrom(buf); err != nil {
				done <- got
				return
			}
			got++
		}
	}()
	for range n {
		c.Write(make([]byte, 100))
		time.Sleep(50 * time.Microsecond)
	}
	got := <-done
	loss := 1 - float64(got)/n
	up, _ := tp.Stats()
	t.Logf("loss %.3f; stats %+v", loss, up)
	if loss < 0.035 || loss > 0.065 {
		t.Fatalf("lost %.3f of packets, want about 0.05", loss)
	}
	if up.DroppedLoss == 0 {
		t.Fatal("netem drops not counted")
	}
}

func TestResetFlow(t *testing.T) {
	tp := setup(t, link.Config{RTT: 10 * time.Millisecond})
	c, s := pair(t, tp, 1005)
	flows, err := tp.TCPFlows(1005)
	if err != nil || len(flows) != 1 {
		t.Fatalf("flows %v, %v", flows, err)
	}
	if err := tp.ResetFlow(flows[0]); err != nil {
		t.Fatal(err)
	}
	for side, conn := range map[string]net.Conn{"client": c, "server": s} {
		conn.SetReadDeadline(time.Now().Add(time.Second))
		_, err := conn.Read(make([]byte, 1))
		if err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("%s still open after reset: %v", side, err)
		}
		if side == "server" && !errors.Is(err, syscall.ECONNRESET) && err != io.EOF {
			t.Logf("server saw %v", err)
		}
	}
}

func TestServerCC(t *testing.T) {
	tp := setup(t, link.Config{RTT: 10 * time.Millisecond})
	tp.ServerCC = "bbr"
	defer func() { tp.ServerCC = "" }()
	_, s := pair(t, tp, 1006)
	s.Write([]byte("x"))
	if out := tp.SS(true, 1006); !strings.Contains(out, "bbr") {
		t.Fatalf("accepted connection is not BBR:\n%s", out)
	}
}

func TestTUN(t *testing.T) {
	tp := setup(t, link.Config{})
	for _, server := range []bool{false, true} {
		dev, err := tp.TUN(server, netip.MustParseAddr("192.168.99.1"), 1420)
		if err != nil {
			t.Fatal(err)
		}
		if mtu, _ := dev.MTU(); mtu != 1420 {
			t.Fatalf("MTU %d", mtu)
		}
		dev.Close()
	}
	tp.WaitGone(time.Second)
}

func TestCrossTrafficSharesTheLine(t *testing.T) {
	const line = 50e6
	cross := &link.CrossTraffic{Mean: 10e6, Peak: 20e6, Every: 20 * time.Millisecond, Flows: 1}
	tp := setup(t, link.Config{Bandwidth: line, RTT: 10 * time.Millisecond, Seed: 1, Cross: cross})
	rate := func() (downloads, all float64) {
		x0 := tp.Crossed()
		_, d0 := tp.Stats()
		start := time.Now()
		time.Sleep(time.Second)
		_, d1 := tp.Stats()
		secs := time.Since(start).Seconds()
		return float64(tp.Crossed()-x0) * 8 / secs, float64(d1.Bytes-d0.Bytes) * 8 / secs
	}
	time.Sleep(500 * time.Millisecond) // slow start
	// The download takes what the datagrams leave, and both go through the bottleneck.
	downloads, all := rate()
	if downloads < 0.4*line || downloads > 0.95*line || all < 0.8*line || all < downloads+0.05*line {
		t.Errorf("neighbours' downloads got %.1f Mbit/s of %.1f on a line of %.0f", downloads/1e6, all/1e6, line/1e6)
	}
	// It ends with the configuration that asked for it.
	setup(t, link.Config{Bandwidth: line, RTT: 10 * time.Millisecond})
	time.Sleep(100 * time.Millisecond)
	if downloads, all := rate(); downloads > 0 || all > 0.01*line {
		t.Errorf("cross traffic goes on without being asked for: %.1f and %.1f Mbit/s", downloads/1e6, all/1e6)
	}
}

func TestUpBatchHoldsWhatTheClientSends(t *testing.T) {
	tp := setup(t, link.Config{Bandwidth: 50e6, RTT: 10 * time.Millisecond, UpBatch: [2]time.Duration{20 * time.Millisecond, 25 * time.Millisecond}})
	client, server := pair(t, tp, 1200)
	// A byte every millisecond, and how often nothing arrived for 12.
	gaps := func(from, to net.Conn) (n int) {
		go func() {
			for range 300 {
				from.Write([]byte{1})
				time.Sleep(time.Millisecond)
			}
		}()
		buf := make([]byte, 1000)
		last := time.Now()
		for got := 0; got < 300; {
			to.SetReadDeadline(time.Now().Add(2 * time.Second))
			m, err := to.Read(buf)
			if err != nil {
				t.Fatal(err)
			}
			if got > 0 && time.Since(last) > 12*time.Millisecond {
				n++
			}
			got, last = got+m, time.Now()
		}
		return n
	}
	if n := gaps(client, server); n < 8 {
		t.Errorf("%d gaps in what the client sends, want one before each batch", n)
	}
	if n := gaps(server, client); n > 3 {
		t.Errorf("%d gaps in what the server sends, which nothing holds", n)
	}
	setup(t, link.Config{RTT: 10 * time.Millisecond})
	if n := gaps(client, server); n > 3 {
		t.Errorf("%d gaps once the path no longer has batches", n)
	}
}

func TestGrowMakesTheWayUpLonger(t *testing.T) {
	c := link.Config{Bandwidth: 50e6, RTT: 10 * time.Millisecond}
	c.Grow.After, c.Grow.By = 500*time.Millisecond, 60*time.Millisecond
	began := time.Now()
	client, server := pair(t, setup(t, c), 1200)
	there := func(from, to net.Conn) time.Duration {
		sent := time.Now()
		from.Write([]byte{1})
		to.SetReadDeadline(sent.Add(2 * time.Second))
		if _, err := to.Read(make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
		return time.Since(sent)
	}
	if up := there(client, server); up > 40*time.Millisecond {
		t.Errorf("%v on the way up at first", up)
	}
	time.Sleep(time.Until(began.Add(time.Second)))
	if up := there(client, server); up < 60*time.Millisecond || up > 100*time.Millisecond {
		t.Errorf("%v on the way up later, want 65ms", up)
	}
	if down := there(server, client); down > 40*time.Millisecond {
		t.Errorf("%v on the way down later", down)
	}
}
