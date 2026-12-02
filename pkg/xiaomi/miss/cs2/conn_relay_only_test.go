package cs2

import (
	"encoding/binary"
	"net"
	"sync/atomic"
	"testing"
)

func TestRelayOnlyCompletesMediaHandoffWithoutReplyingToDirectPeer(t *testing.T) {
	listen := func(port int) *net.UDPConn {
		t.Helper()
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	relay, media, session, direct := listen(32100), listen(0), listen(0), listen(0)
	var directPackets atomic.Int64
	go func() {
		b := make([]byte, 1500)
		for {
			_, _, err := direct.ReadFromUDP(b)
			if err != nil {
				return
			}
			directPackets.Add(1)
		}
	}()
	go func() {
		b := make([]byte, 1500)
		for {
			n, from, err := relay.ReadFromUDP(b)
			if err != nil {
				return
			}
			if n < 4 {
				continue
			}
			if b[1] == msgCloudConnect {
				info := make([]byte, 20)
				info[0], info[1], info[3], info[5] = magic, msgNatPunch, 16, 2
				binary.LittleEndian.PutUint16(info[6:8], uint16(direct.LocalAddr().(*net.UDPAddr).Port))
				copy(info[8:12], []byte{1, 0, 0, 127})
				relay.WriteToUDP(info, from)
				handoff := make([]byte, 16)
				handoff[0], handoff[1], handoff[3] = magic, msgMediaHandoff, 12
				binary.LittleEndian.PutUint16(handoff[6:8], uint16(media.LocalAddr().(*net.UDPAddr).Port))
				copy(handoff[8:12], []byte{1, 0, 0, 127})
				copy(handoff[12:], []byte{1, 2, 3, 4})
				relay.WriteToUDP(handoff, from)
				// A direct ready response races the real relay handshake. Relay-only
				// must ignore it and must not send punches to this advertised camera.
				direct.WriteToUDP([]byte{magic, msgP2PRdyUDP, 0, 0}, from)
			}
		}
	}()
	go func() {
		b := make([]byte, 1500)
		for {
			n, from, err := media.ReadFromUDP(b)
			if err != nil {
				return
			}
			if n < 4 {
				continue
			}
			switch b[1] {
			case 0x70:
				media.WriteToUDP([]byte{magic, 0x71, 0, 0}, from)
			case 0x72:
				ready := make([]byte, 12)
				ready[0], ready[1], ready[3] = magic, 0x73, 8
				copy(ready[4:8], []byte{5, 6, 7, 8})
				binary.BigEndian.PutUint16(ready[8:10], uint16(session.LocalAddr().(*net.UDPAddr).Port))
				media.WriteToUDP(ready, from)
			}
		}
	}()
	go func() {
		b := make([]byte, 1500)
		for {
			n, from, err := session.ReadFromUDP(b)
			if err != nil {
				return
			}
			if n >= 4 && b[1] == msgMediaPunch {
				session.WriteToUDP([]byte{magic, msgMediaPunchAck, 0, 0}, from)
			}
		}
	}()
	conn, err := cloudHandshakeWithSource("ABCDEF-123456-GHIJK", "127.0.0.1", true, net.IPv4(127, 0, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if conn.RemoteAddr().String() != session.LocalAddr().String() || conn.(*udpConn).route != "relay" {
		t.Fatalf("relay-only selected %s with route %q", conn.RemoteAddr(), conn.(*udpConn).route)
	}
	if directPackets.Load() != 0 {
		t.Fatalf("relay-only contacted direct camera %d times", directPackets.Load())
	}
}
