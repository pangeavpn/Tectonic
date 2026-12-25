//go:build !linux

package server

import "net"

func segmentWriter(*net.UDPConn) func([]byte, int) error { return nil }
