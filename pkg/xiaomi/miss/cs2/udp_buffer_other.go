//go:build !linux

package cs2

import "net"

// The effective buffer size is currently unmeasured on non-Linux platforms.
func udpReceiveBufferSize(conn *net.UDPConn) (int, error) { return -1, nil }
