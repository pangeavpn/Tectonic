//go:build linux

package server

import (
	"encoding/binary"
	"net"
	"unsafe"

	"golang.org/x/sys/unix"
)

// segmentWriter returns a function that sends b to c's peer as datagrams of
// size bytes in one system call, or nil if the kernel has no UDP_SEGMENT
// (before 4.18). The function must not be called concurrently.
//
// The kernel cuts a segmented datagram before it reaches a socket that has
// not asked for whole ones, so the receiver needs to know nothing of it.
func segmentWriter(c *net.UDPConn) func(b []byte, size int) error {
	rc, err := c.SyscallConn()
	if err != nil {
		return nil
	}
	has := false
	rc.Control(func(fd uintptr) {
		_, err := unix.GetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_SEGMENT)
		has = err == nil
	})
	if !has {
		return nil
	}
	oob := make([]byte, unix.CmsgSpace(2))
	h := (*unix.Cmsghdr)(unsafe.Pointer(&oob[0]))
	h.Level, h.Type = unix.SOL_UDP, unix.UDP_SEGMENT
	h.SetLen(unix.CmsgLen(2))
	return func(b []byte, size int) error {
		binary.NativeEndian.PutUint16(oob[unix.CmsgLen(0):], uint16(size))
		_, _, err := c.WriteMsgUDP(b, oob, nil)
		return err
	}
}
