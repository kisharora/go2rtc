package cs2

import (
	"net"
	"syscall"
)

// Linux doubles SO_RCVBUF for bookkeeping and may clamp the request to the
// host limit. This is the actual kernel value, not the requested payload size.
func udpReceiveBufferSize(conn *net.UDPConn) (int, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var size int
	var socketErr error
	if err = raw.Control(func(fd uintptr) {
		size, socketErr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF)
	}); err != nil {
		return 0, err
	}
	return size, socketErr
}
