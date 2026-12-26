// Package keepalive reads a connection's TCP keep-alive back from the system, for tests.
package keepalive

import (
	"cmp"
	"net"
	"time"

	"golang.org/x/sys/unix"
)

// Of reports whether c keeps alive, after how much silence, and how often from there.
func Of(c net.Conn) (on bool, idle, interval time.Duration, err error) {
	rc, err := c.(*net.TCPConn).SyscallConn()
	if err != nil {
		return false, 0, 0, err
	}
	var failed error
	err = rc.Control(func(fd uintptr) {
		get := func(level, opt int) int {
			v, e := unix.GetsockoptInt(int(fd), level, opt)
			failed = cmp.Or(failed, e)
			return v
		}
		on = get(unix.SOL_SOCKET, unix.SO_KEEPALIVE) != 0
		idle = time.Duration(get(unix.IPPROTO_TCP, unix.TCP_KEEPIDLE)) * time.Second
		interval = time.Duration(get(unix.IPPROTO_TCP, unix.TCP_KEEPINTVL)) * time.Second
	})
	return on, idle, interval, cmp.Or(err, failed)
}
