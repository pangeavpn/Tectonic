// Package keepalive reads a connection's TCP keep-alive back from the system, for tests.
package keepalive

import (
	"cmp"
	"net"
	"time"

	"golang.org/x/sys/windows"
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
			v, e := windows.GetsockoptInt(windows.Handle(fd), level, opt)
			failed = cmp.Or(failed, e)
			return v
		}
		on = get(windows.SOL_SOCKET, windows.SO_KEEPALIVE) != 0
		idle = time.Duration(get(windows.IPPROTO_TCP, windows.TCP_KEEPIDLE)) * time.Second
		interval = time.Duration(get(windows.IPPROTO_TCP, windows.TCP_KEEPINTVL)) * time.Second
	})
	return on, idle, interval, cmp.Or(err, failed)
}
