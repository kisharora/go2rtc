package cs2

import (
	"net"
	"testing"
	"time"
)

func TestCloudSourceBindingControlsActualUDPSourceWithoutChangingOtherSockets(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	raw, err := newUDPConnFrom(server.LocalAddr().String(), 0, net.IPv4(127, 0, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err = raw.Write([]byte("source-path-probe")); err != nil {
		t.Fatal(err)
	}
	server.SetReadDeadline(time.Now().Add(time.Second))
	b := make([]byte, 128)
	n, from, err := server.ReadFromUDP(b)
	if err != nil || string(b[:n]) != "source-path-probe" || !from.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("source binding not applied: source=%v err=%v", from, err)
	}
	ordinary, err := newUDPConn(server.LocalAddr().String(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer ordinary.Close()
	if !ordinary.LocalAddr().(*net.UDPAddr).IP.IsUnspecified() {
		t.Fatal("one camera source choice changed the default")
	}
}
func TestCloudSourceOptionsRejectUnsupportedAddressesAndOwnTheirCopy(t *testing.T) {
	for _, s := range []string{"0.0.0.0", "255.255.255.255", "224.0.0.1", "::1"} {
		if _, err := (TransportOptions{CloudSourceIP: net.ParseIP(s)}).normalized(); err == nil {
			t.Fatalf("invalid source %s accepted", s)
		}
	}
	ip := net.IPv4(127, 0, 0, 1).To4()
	o, err := (TransportOptions{CloudSourceIP: ip}).normalized()
	if err != nil {
		t.Fatal(err)
	}
	ip[0] = 99
	if !o.CloudSourceIP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatal("caller can mutate an active source choice")
	}
}
