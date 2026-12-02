package cs2

import (
	"bytes"
	"net"
	"testing"
	"time"
)

func TestCameraUDPBufferPreservesQueuedBurstAndReportsSocket(t *testing.T) {
	raw, err := newUDPConn("127.0.0.1", 32100)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	receiver := raw.(*udpConn)
	sender, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	receiver.addr = sender.LocalAddr().(*net.UDPAddr)
	target := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: receiver.LocalAddr().(*net.UDPAddr).Port}
	// Deliberately read only after a burst is queued, as happens when decoding
	// or a scheduler pause delays the transport worker.
	for i := 0; i < 64; i++ {
		packet := bytes.Repeat([]byte{byte(i)}, 1200)
		if _, err := sender.WriteToUDP(packet, target); err != nil {
			t.Fatal(err)
		}
	}
	receiver.SetReadDeadline(time.Now().Add(time.Second))
	for i := 0; i < 64; i++ {
		packet := make([]byte, 1500)
		n, err := receiver.Read(packet)
		if err != nil || n != 1200 || !bytes.Equal(packet[:n], bytes.Repeat([]byte{byte(i)}, 1200)) {
			t.Fatalf("queued datagram %d: length=%d error=%v", i, n, err)
		}
	}
	stats := (&Conn{Conn: receiver}).TransportStats()
	if stats.LocalAddr != receiver.LocalAddr().String() || stats.ReceiveBufferBytes != receiver.receiveBufferBytes {
		t.Fatalf("socket diagnostics do not identify the receiving socket: %+v", stats)
	}
	if stats.ReceiveBufferBytes == 0 {
		t.Fatal("effective buffer size silently missing")
	}
}
