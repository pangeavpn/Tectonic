//go:build linux

package lane

import (
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func setNotSentLowat(rc syscall.RawConn, n int) bool {
	var err error
	if cerr := rc.Control(func(fd uintptr) {
		err = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, n)
	}); cerr != nil {
		return false
	}
	return err == nil
}

func readTCPInfo(rc syscall.RawConn) (tcpInfo, bool) {
	var ti *unix.TCPInfo
	var err error
	if cerr := rc.Control(func(fd uintptr) {
		ti, err = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
	}); cerr != nil || err != nil || ti == nil {
		return tcpInfo{}, false
	}
	mss := float64(ti.Snd_mss)
	// In flight is what has been sent and neither acknowledged, delivered
	// out of order nor given up for lost, plus what was sent again.
	inflight := int64(ti.Unacked) - int64(ti.Sacked) - int64(ti.Lost) + int64(ti.Retrans)
	info := tcpInfo{
		rtt:      time.Duration(ti.Rtt) * time.Microsecond,
		minRTT:   time.Duration(ti.Min_rtt) * time.Microsecond,
		rate:     float64(ti.Delivery_rate),
		retrans:  uint64(ti.Total_retrans),
		stalled:  ti.Retransmits > 0,
		cwnd:     float64(ti.Snd_cwnd) * mss,
		inflight: float64(max(inflight, 0)) * mss,
		notsent:  float64(ti.Notsent_bytes),
		mss:      mss,
		rto:      time.Duration(ti.Rto) * time.Microsecond,

		bytesSent:   ti.Bytes_sent,
		bytesResent: ti.Bytes_retrans,
		segsSent:    ti.Data_segs_out,
		delivered:   ti.Delivered,
	}
	if ti.Min_rtt == ^uint32(0) {
		info.minRTT = 0 // no sample yet
	}
	if ti.Pacing_rate != ^uint64(0) {
		info.pacing = float64(ti.Pacing_rate)
	}
	return info, true
}

// pacedByDesign reports whether the connection's congestion control always
// paces: BBR, in any version.
func pacedByDesign(rc syscall.RawConn) bool {
	var name string
	rc.Control(func(fd uintptr) {
		name, _ = unix.GetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION)
	})
	return strings.HasPrefix(name, "bbr")
}

// readBBR returns what BBR says about the connection, if that is what it runs.
func readBBR(rc syscall.RawConn) (bbrInfo, bool) {
	var bi *unix.TCPBBRInfo
	var err error
	if cerr := rc.Control(func(fd uintptr) {
		bi, err = unix.GetsockoptTCPCCBBRInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_CC_INFO)
	}); cerr != nil || err != nil || bi == nil || bi.Min_rtt == 0 {
		return bbrInfo{}, false
	}
	return bbrInfo{
		minRTT: time.Duration(bi.Min_rtt) * time.Microsecond,
		// Only the cut runs with no gain on the window: 1, in units of 1/256.
		probing: bi.Cwnd_gain == 1<<8,
	}, true
}

// setReceiveWindow has the connection offer its peer a window of about n bytes from now on, and stops
// the kernel from raising that by itself.
//
// SO_RCVBUF would stop at net.core.rmem_max, which is 208 KB on most systems, so this takes the option
// a process with CAP_NET_ADMIN has. Without that it reports false and changes nothing: a buffer set too
// low and fixed there is worse than one the kernel sizes.
func setReceiveWindow(rc syscall.RawConn, n int) bool {
	var err error
	if cerr := rc.Control(func(fd uintptr) {
		// The kernel doubles n for its own bookkeeping, and with its default tcp_adv_win_scale offers
		// half of the result. An earlier window clamp would still hold, so that goes first.
		if err = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_WINDOW_CLAMP, 2*maxReceiveWindow); err == nil {
			err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, n)
		}
	}); cerr != nil {
		return false
	}
	return err == nil
}
