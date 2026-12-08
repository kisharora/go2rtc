package miss

import (
	"net/url"
	"testing"
	"time"
)

func TestExplicitCameraACKProfile(t *testing.T) {
	for _, value := range []string{"5", "10", "20"} {
		options, err := cs2TransportOptions(url.Values{"ack_ms": {value}})
		if err != nil || options.ACKInterval == 0 {
			t.Fatalf("profile %q: %v", value, err)
		}
	}
	options, err := cs2TransportOptions(url.Values{})
	if err != nil || options.ACKInterval != 0 || options.ACKIntervalExplicit {
		t.Fatal("default changed")
	}
	options, err = cs2TransportOptions(url.Values{"ack_ms": {"5"}})
	if err != nil || options.ACKInterval != 5*time.Millisecond || !options.ACKIntervalExplicit {
		t.Fatal("profile units")
	}
	for _, value := range []string{"-1", "0", "21", "5ms", "5000000000"} {
		if _, err := cs2TransportOptions(url.Values{"ack_ms": {value}}); err == nil {
			t.Fatalf("invalid profile %q accepted", value)
		}
	}
}

func TestExplicitCameraRecoveryBudget(t *testing.T) {
	options, err := cs2TransportOptions(url.Values{"gap_ms": {"4000"}, "ack_ms": {"5"}})
	if err != nil || options.GapTimeout != 4*time.Second || options.ACKInterval != 5*time.Millisecond {
		t.Fatal("camera recovery profile lost its units or ACK setting", options, err)
	}
	for _, value := range []string{"-1", "0", "99", "15001", "4s", "5000000000"} {
		if _, err := cs2TransportOptions(url.Values{"gap_ms": {value}}); err == nil {
			t.Fatalf("invalid recovery budget %q accepted", value)
		}
	}
}

func TestExplicitRelayOnlyProfile(t *testing.T) {
	for _, value := range []string{"", "auto", "relay"} {
		options, err := cs2TransportOptions(url.Values{"cs2_route": {value}})
		if err != nil || options.RelayOnly != (value == "relay") {
			t.Fatalf("profile %q = %+v, %v", value, options, err)
		}
	}
	if _, err := cs2TransportOptions(url.Values{"cs2_route": {"direct"}}); err == nil {
		t.Fatal("unknown route silently accepted")
	}
}

func TestExplicitCloudSourceIPIsValidatedWithoutChangingDefault(t *testing.T) {
	options, err := cs2TransportOptions(url.Values{})
	if err != nil || options.CloudSourceIP != nil {
		t.Fatal("default acquired a source binding", options, err)
	}
	options, err = cs2TransportOptions(url.Values{"cs2_cloud_source_ip": {"198.51.100.10"}})
	if err != nil || options.CloudSourceIP.String() != "198.51.100.10" {
		t.Fatal("explicit source binding lost", options, err)
	}
	for _, value := range []string{"0.0.0.0", "255.255.255.255", "224.0.0.1", "::1", "host.local", "198.51.100.10:1234"} {
		if _, err := cs2TransportOptions(url.Values{"cs2_cloud_source_ip": {value}}); err == nil {
			t.Fatalf("invalid source %q accepted", value)
		}
	}
}
