package cs2

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"
)

func decodeCloudReport(cipher []byte) []byte {
	key := deriveCryptoKey([]byte(cs2CryptoKey))
	out := make([]byte, len(cipher))
	var prev byte
	for i, b := range cipher {
		out[i] = b ^ selectTableElement(key, prev)
		prev = b
	}
	return out
}

func TestRegisterCloudSessionReportsEveryRelayAndPreservesPeer(t *testing.T) {
	c, peer := closeTestPair(t)
	uc := c.Conn.(*udpConn)
	var relays []*net.UDPAddr
	var listeners []*net.UDPConn
	for i := 0; i < 3; i++ {
		relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { relay.Close() })
		listeners = append(listeners, relay)
		relays = append(relays, relay.LocalAddr().(*net.UDPAddr))
	}
	localIP, wanIP := net.ParseIP("192.0.2.1"), net.ParseIP("198.51.100.2")
	actualPeer := peer.LocalAddr().(*net.UDPAddr)
	// The completed handshake must remove its expiring read/write deadlines.
	uc.SetDeadline(time.Now().Add(-time.Second))
	// Give only writes enough time to publish the final reports.
	uc.SetWriteDeadline(time.Now().Add(time.Second))
	conn, err := registerCloudSession(uc, "ABCDEF-123456-GHIJK", relays, localIP, 40000, wanIP, 50000, actualPeer, 42, time.Now().Add(-750*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	for _, relay := range listeners {
		relay.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 128)
		n, _, err := relay.ReadFromUDP(buf)
		if err != nil {
			t.Fatal(err)
		}
		if n != 88 || !bytes.Equal(buf[:4], []byte{magic, msgCloudAuth, 0, 84}) {
			t.Fatalf("report header/length = %x/%d", buf[:4], n)
		}
		p := decodeCloudReport(buf[4:n])
		if got := binary.BigEndian.Uint32(p[20:24]); got != 42 {
			t.Fatalf("SDK handle = %d", got)
		}
		if got := binary.BigEndian.Uint16(p[28:30]); got < 750 || got > 3000 {
			t.Fatalf("connection duration = %dms", got)
		}
		for _, offset := range []int{36, 52, 68} {
			if !bytes.Equal(p[offset:offset+2], []byte{0, 2}) {
				t.Fatalf("family at %d", offset)
			}
		}
		if binary.LittleEndian.Uint16(p[38:40]) != 40000 || !bytes.Equal(p[40:44], []byte{1, 2, 0, 192}) {
			t.Fatal("local address mismatch")
		}
		if binary.LittleEndian.Uint16(p[54:56]) != 50000 || !bytes.Equal(p[56:60], []byte{2, 100, 51, 198}) {
			t.Fatal("observed WAN address mismatch")
		}
		if binary.LittleEndian.Uint16(p[70:72]) != uint16(actualPeer.Port) || !bytes.Equal(p[72:76], []byte{1, 0, 0, 127}) {
			t.Fatal("responding peer mismatch")
		}
	}
	if conn.RemoteAddr().String() != actualPeer.String() {
		t.Fatalf("media destination = %s", conn.RemoteAddr())
	}
	if _, err := conn.Write([]byte{magic, msgPing, 0, 0}); err != nil {
		t.Fatal(err)
	}
	expectControl(t, peer, msgPing)
	peer.WriteToUDP([]byte{magic, msgPong, 0, 0}, uc.LocalAddr().(*net.UDPAddr))
	if _, err := conn.Read(make([]byte, 32)); err != nil {
		t.Fatalf("handshake deadline retained: %v", err)
	}
}

func TestRegisterCloudSessionFailureClosesSocket(t *testing.T) {
	c, peer := closeTestPair(t)
	uc := c.Conn.(*udpConn)
	conn, err := registerCloudSession(uc, "invalid", nil, nil, 0, nil, 0, peer.LocalAddr().(*net.UDPAddr), 1, time.Now())
	if err == nil || conn != nil {
		t.Fatalf("invalid report = %v, %v", conn, err)
	}
	if _, err := uc.Write([]byte{magic, msgPing, 0, 0}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("failed registration retained socket: %v", err)
	}
}

func TestCloudHandshakeWaitsForUDPReady(t *testing.T) {
	// Use the portable loopback address; macOS does not bind arbitrary 127/8 aliases.
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 32100})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { relay.Close() })
	tcpSent := make(chan *net.UDPAddr, 1)
	go func() {
		buf := make([]byte, 512)
		announced := false
		sentTCP := false
		for {
			n, from, err := relay.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < 4 {
				continue
			}
			if buf[1] == msgCloudConnect && !announced {
				announced = true
				info := make([]byte, 20)
				info[0], info[1], info[3], info[5] = magic, msgNatPunch, 16, 2
				binary.LittleEndian.PutUint16(info[6:8], 32100)
				copy(info[8:12], []byte{1, 0, 0, 127})
				relay.WriteToUDP(info, from)
			}
			if buf[1] == 0x67 && !sentTCP {
				sentTCP = true
				ready := make([]byte, 48)
				ready[0], ready[1], ready[3] = magic, msgP2PRdyTCP, 44
				relay.WriteToUDP(ready, from)
				tcpSent <- from
			}
		}
	}()
	type dialResult struct {
		conn net.Conn
		err  error
	}
	result := make(chan dialResult, 1)
	go func() {
		conn, err := cloudHandshake("ABCDEF-123456-GHIJK", "127.0.0.1")
		result <- dialResult{conn, err}
	}()
	var client *net.UDPAddr
	select {
	case client = <-tcpSent:
	case <-time.After(2 * time.Second):
		t.Fatal("lookup did not reach the punching stage")
	}
	select {
	case r := <-result:
		if r.conn != nil {
			r.conn.Close()
		}
		t.Fatalf("UDP handshake completed on TCP-ready: %v", r.err)
	case <-time.After(150 * time.Millisecond):
	}
	ready := make([]byte, 24)
	ready[0], ready[1], ready[3] = magic, msgP2PRdyUDP, 20
	relay.WriteToUDP(ready, client)
	select {
	case r := <-result:
		if r.err != nil {
			t.Fatal(r.err)
		}
		r.conn.Close()
	case <-time.After(time.Second):
		t.Fatal("UDP-ready did not complete the handshake promptly")
	}
}

func TestLegacyDirectPunchUsesActualResponderAfterPhaseC(t *testing.T) {
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 32100})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	advertised, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer advertised.Close()
	actual, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer actual.Close()
	go func() {
		b := make([]byte, 1500)
		for {
			n, from, err := relay.ReadFromUDP(b)
			if err != nil {
				return
			}
			if n >= 4 && b[1] == msgCloudConnect {
				info := make([]byte, 20)
				info[0], info[1], info[3], info[5] = magic, msgNatPunch, 16, 2
				binary.LittleEndian.PutUint16(info[6:8], uint16(advertised.LocalAddr().(*net.UDPAddr).Port))
				copy(info[8:12], []byte{1, 0, 0, 127})
				relay.WriteToUDP(info, from)
			}
		}
	}()
	cameraDone := make(chan error, 1)
	go func() {
		advertised.SetReadDeadline(time.Now().Add(5 * time.Second))
		b := make([]byte, 1500)
		n, from, err := advertised.ReadFromUDP(b)
		if err != nil {
			cameraDone <- err
			return
		}
		if n < 4 || b[1] != msgCloudAuth {
			cameraDone <- fmt.Errorf("phase D did not send auth")
			return
		}
		actual.WriteToUDP([]byte{magic, msgPunchPkt, 0, 0}, from)
		actual.SetReadDeadline(time.Now().Add(time.Second))
		n, _, err = actual.ReadFromUDP(b)
		if err != nil {
			cameraDone <- err
			return
		}
		if n < 4 || b[1] != msgPunchPkt {
			cameraDone <- fmt.Errorf("punch echoed to wrong responder")
			return
		}
		n, _, err = actual.ReadFromUDP(b)
		if err != nil {
			cameraDone <- err
			return
		}
		if n < 4 || b[1] != msgP2PRdyUDP {
			cameraDone <- fmt.Errorf("ready sent to wrong responder")
			return
		}
		actual.WriteToUDP([]byte{magic, msgP2PRdyUDP, 0, 0}, from)
		cameraDone <- nil
	}()
	conn, err := cloudHandshake("ABCDEF-123456-GHIJK", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := <-cameraDone; err != nil {
		t.Fatal(err)
	}
	if conn.RemoteAddr().String() != actual.LocalAddr().String() {
		t.Fatalf("actual peer=%s wanted=%s advertised=%s", conn.RemoteAddr(), actual.LocalAddr(), advertised.LocalAddr())
	}
	if _, err := conn.Write([]byte{magic, msgPing, 0, 0}); err != nil {
		t.Fatal(err)
	}
	actual.SetReadDeadline(time.Now().Add(time.Second))
	b := make([]byte, 32)
	n, _, err := actual.ReadFromUDP(b)
	if err != nil || !bytes.Equal(b[:n], []byte{magic, msgPing, 0, 0}) {
		t.Fatalf("post-handshake actual peer write=%x/%v", b[:n], err)
	}
}

func TestBuildP2PIDBlockSupportsCNAndRejectsOversizedWithoutEcho(t *testing.T) {
	cn, err := buildP2PIDBlock("XMSYCNX-664931-PEPMU")
	if err != nil {
		t.Fatal(err)
	}
	wantCN := []byte{'X', 'M', 'S', 'Y', 'C', 'N', 'X', 0, 0x00, 0x0a, 0x25, 0x63, 'P', 'E', 'P', 'M', 'U', 0, 0, 0}
	if !bytes.Equal(cn, wantCN) {
		t.Fatalf("CN block = %x, want %x", cn, wantCN)
	}
	in6, err := buildP2PIDBlock("ABCDEF-123456-GHIJK")
	if err != nil {
		t.Fatal(err)
	}
	if in6[6] != 0 || in6[7] != 0 || binary.BigEndian.Uint32(in6[8:12]) != 123456 {
		t.Fatalf("6-char layout regression: %x", in6)
	}
	if _, err := buildP2PIDBlock("TOOLONG99-1-ABCDE"); err == nil || bytes.Contains([]byte(err.Error()), []byte("TOOLONG99")) {
		t.Fatalf("expected error without echoing p2p prefix, got: %v", err)
	}
}

func TestWorkerAnswersXiaovvReadyAndCamPunches(t *testing.T) {
	c, peer := closeTestPair(t)
	c.initialize()
	go c.worker()

	block := []byte("XMSYCNX\x00\x00\x0a\x25\x63PEPMU\x00\x00\x00")
	rdy := append([]byte{magic, msgP2PRdyUDP, 0x00, 0x14}, block...)
	if _, err := peer.WriteToUDP(rdy, c.Conn.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	peer.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 64)
	n, _, err := peer.ReadFromUDP(buf)
	if err != nil || n != 24 || buf[1] != msgPunchPkt || !bytes.Equal(buf[4:24], block) {
		t.Fatalf("ready reply = %d bytes (%x), err=%v", n, buf[:n], err)
	}

	// Wait past the 100ms punch rate limit, then verify 0x41 camera punch gets 0x41 + empty 0x42.
	time.Sleep(120 * time.Millisecond)
	camPunch := append([]byte{magic, msgPunchPkt, 0x00, 0x14}, block...)
	if _, err := peer.WriteToUDP(camPunch, c.Conn.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	n, _, err = peer.ReadFromUDP(buf)
	if err != nil || n != 24 || buf[1] != msgPunchPkt || !bytes.Equal(buf[4:24], block) {
		t.Fatalf("cam punch reply = %d bytes (%x), err=%v", n, buf[:n], err)
	}
	expectControl(t, peer, msgP2PRdyUDP)
}
