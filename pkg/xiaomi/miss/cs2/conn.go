package cs2

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// TransportOptions selects an explicit measured ACK profile. Zero values take
// the measured defaults (5ms ACKs for WAN/relay, 12s gap budget). GapTimeout bounds how long live media waits for a missing UDP
// sequence; expiry closes the session so reconnect starts at a frame boundary.
type TransportOptions struct {
	ACKInterval         time.Duration
	ACKIntervalExplicit bool
	GapTimeout          time.Duration
	// RelayOnly is an explicit per-camera diagnostic profile. Auto remains the default.
	RelayOnly bool
	// CloudSourceIP binds only cloud UDP media to a local IPv4 path.
	// LAN discovery keeps its route; this never modifies system routes.
	CloudSourceIP net.IP
}

func (o TransportOptions) normalized() (TransportOptions, error) {
	if o.CloudSourceIP != nil {
		if o.CloudSourceIP.To4() == nil || (!o.CloudSourceIP.IsGlobalUnicast() && !o.CloudSourceIP.IsLoopback()) {
			return o, errors.New("cs2: cloud source must be a local unicast IPv4 address")
		}
		o.CloudSourceIP = bytes.Clone(o.CloudSourceIP.To4())
	}
	if o.ACKInterval == 0 {
		// Xiaomi Home ACKs within ~10ms (p95); 5ms kept Tawa and Gate
		// advancing in the 2026-10-19 A/B runs where 20ms stalled them.
		o.ACKInterval = 5 * time.Millisecond
	}
	if o.ACKInterval != 5*time.Millisecond && o.ACKInterval != 10*time.Millisecond && o.ACKInterval != 20*time.Millisecond {
		return o, errors.New("cs2: ACK interval must be 5, 10 or 20ms")
	}
	if o.GapTimeout == 0 {
		// Match Xiaomi Home's 9.42s observed stall recovery and producer
		// sourceRecoveryTimeout (12s) so recoverable holes survive without
		// forcing a slow reconnect.
		o.GapTimeout = 12 * time.Second
	}
	if o.GapTimeout < 100*time.Millisecond || o.GapTimeout > 15*time.Second {
		return o, errors.New("cs2: live gap timeout must be between 100ms and 15s")
	}
	return o, nil
}

func newConn(conn net.Conn, options TransportOptions) *Conn {
	_, isTCP := conn.(*tcpConn)
	c := &Conn{Conn: conn, isTCP: isTCP, options: options, channels: [4]*dataChannel{
		newDataChannel(32, 10), nil, newDataChannel(250, 1000), nil,
	}}
	c.initialize()
	go c.worker()
	return c
}

func Dial(host, transport string) (*Conn, error) {
	return DialWithOptions(host, transport, TransportOptions{})
}

func DialWithOptions(host, transport string, options TransportOptions) (*Conn, error) {
	options, err := options.normalized()
	if err != nil {
		return nil, err
	}
	return dialUntil(host, transport, options, time.Now().Add(5*time.Second))
}

// DialUntil bounds LAN discovery. The caller applies the same absolute
// deadline to authentication, so fallback does not wait for two budgets.
func DialUntil(host, transport string, options TransportOptions, deadline time.Time) (*Conn, error) {
	options, err := options.normalized()
	if err != nil {
		return nil, err
	}
	return dialUntil(host, transport, options, deadline)
}

func dialUntil(host, transport string, options TransportOptions, deadline time.Time) (*Conn, error) {
	if !deadline.After(time.Now()) {
		return nil, context.DeadlineExceeded
	}
	conn, err := handshakeUntil(host, transport, deadline)
	if err != nil {
		return nil, err
	}
	return newConn(conn, options), nil
}

// DialCloud establishes the existing cloud-assisted CS2 session. Selected
// direct/relay endpoint identity is available through TransportStats.
func DialCloud(p2pID, relayHost string) (*Conn, error) {
	return DialCloudWithOptions(p2pID, relayHost, TransportOptions{})
}

func DialCloudWithOptions(p2pID, relayHost string, options TransportOptions) (*Conn, error) {
	options, err := options.normalized()
	if err != nil {
		return nil, err
	}
	conn, err := cloudHandshakeWithSource(p2pID, relayHost, options.RelayOnly, options.CloudSourceIP)
	if err != nil {
		return nil, err
	}
	return newConn(conn, options), nil
}

// cs2CryptoKey is the universal key string used by the CS2-Network
// P2P_Proprietary_Encrypt cipher, extracted from camera firmware
// disassembly. The same constant is found in cameras of multiple
// vendors that license the CS2-Network SDK (see e.g. the VStarcam
// reverse engineering by BrownFineSecurity).
const cs2CryptoKey = "SSD@cs2-network."

// cs2LookupTable is the 256-byte permutation used by the CS2-Network
// cipher. Identical to the table observed in VStarcam firmware.
var cs2LookupTable = [256]byte{
	0x7c, 0x9c, 0xe8, 0x4a, 0x13, 0xde, 0xdc, 0xb2, 0x2f, 0x21, 0x23, 0xe4, 0x30, 0x7b, 0x3d, 0x8c,
	0xbc, 0x0b, 0x27, 0x0c, 0x3c, 0xf7, 0x9a, 0xe7, 0x08, 0x71, 0x96, 0x00, 0x97, 0x85, 0xef, 0xc1,
	0x1f, 0xc4, 0xdb, 0xa1, 0xc2, 0xeb, 0xd9, 0x01, 0xfa, 0xba, 0x3b, 0x05, 0xb8, 0x15, 0x87, 0x83,
	0x28, 0x72, 0xd1, 0x8b, 0x5a, 0xd6, 0xda, 0x93, 0x58, 0xfe, 0xaa, 0xcc, 0x6e, 0x1b, 0xf0, 0xa3,
	0x88, 0xab, 0x43, 0xc0, 0x0d, 0xb5, 0x45, 0x38, 0x4f, 0x50, 0x22, 0x66, 0x20, 0x7f, 0x07, 0x5b,
	0x14, 0x98, 0x1d, 0x9b, 0xa7, 0x2a, 0xb9, 0xa8, 0xcb, 0xf1, 0xfc, 0x49, 0x47, 0x06, 0x3e, 0xb1,
	0x0e, 0x04, 0x3a, 0x94, 0x5e, 0xee, 0x54, 0x11, 0x34, 0xdd, 0x4d, 0xf9, 0xec, 0xc7, 0xc9, 0xe3,
	0x78, 0x1a, 0x6f, 0x70, 0x6b, 0xa4, 0xbd, 0xa9, 0x5d, 0xd5, 0xf8, 0xe5, 0xbb, 0x26, 0xaf, 0x42,
	0x37, 0xd8, 0xe1, 0x02, 0x0a, 0xae, 0x5f, 0x1c, 0xc5, 0x73, 0x09, 0x4e, 0x69, 0x24, 0x90, 0x6d,
	0x12, 0xb3, 0x19, 0xad, 0x74, 0x8a, 0x29, 0x40, 0xf5, 0x2d, 0xbe, 0xa5, 0x59, 0xe0, 0xf4, 0x79,
	0xd2, 0x4b, 0xce, 0x89, 0x82, 0x48, 0x84, 0x25, 0xc6, 0x91, 0x2b, 0xa2, 0xfb, 0x8f, 0xe9, 0xa6,
	0xb0, 0x9e, 0x3f, 0x65, 0xf6, 0x03, 0x31, 0x2e, 0xac, 0x0f, 0x95, 0x2c, 0x5c, 0xed, 0x39, 0xb7,
	0x33, 0x6c, 0x56, 0x7e, 0xb4, 0xa0, 0xfd, 0x7a, 0x81, 0x53, 0x51, 0x86, 0x8d, 0x9f, 0x77, 0xff,
	0x6a, 0x80, 0xdf, 0xe2, 0xbf, 0x10, 0xd7, 0x75, 0x64, 0x57, 0x76, 0xf3, 0x55, 0xcd, 0xd0, 0xc8,
	0x18, 0xe6, 0x36, 0x41, 0x62, 0xcf, 0x99, 0xf2, 0x32, 0x4c, 0x67, 0x60, 0x61, 0x92, 0xca, 0xd3,
	0xea, 0x63, 0x7d, 0x16, 0xb6, 0x8e, 0xd4, 0x68, 0x35, 0xc3, 0x52, 0x9d, 0x46, 0x44, 0x1e, 0x17,
}

// deriveCryptoKey returns the 4-byte stream-cipher state derived from a
// key string. Mirrors the SDK's key-schedule (truncated at 20 bytes).
func deriveCryptoKey(key []byte) [4]byte {
	var c [4]byte
	n := len(key)
	if n > 20 {
		n = 20
	}
	for i := 0; i < n; i++ {
		b := key[i]
		c[0] += b
		c[1] -= b
		c[2] += b / 3
		c[3] ^= b
	}
	return c
}

// selectTableElement returns the keystream byte for the given previous
// ciphertext byte: table[(prev + c_key[prev & 3]) & 0xff].
func selectTableElement(c [4]byte, prev byte) byte {
	return cs2LookupTable[byte(prev+c[prev&3])]
}

// encryptP2P applies the CS2-Network P2P_Proprietary_Encrypt cipher
// to plaintext. The cipher is a stream cipher with previous-ciphertext-byte
// feedback; the same routine decrypts when fed ciphertext, because the
// feedback variable always reads from the cipher side.
func encryptP2P(plain []byte) []byte {
	c := deriveCryptoKey([]byte(cs2CryptoKey))
	out := make([]byte, len(plain))
	var prev byte = 0
	for i, p := range plain {
		out[i] = p ^ selectTableElement(c, prev)
		prev = out[i]
	}
	return out
}

// buildP2PIDBlock encodes a p2p_id string of the form "PREFIX-NUM-SUFFIX"
// into the 20-byte canonical block used by 0x20 (connect) and 0x41 (punch):
//
//	[ 0.. 7] prefix (up to 8 bytes, null-padded) e.g. "ABCDEF" or "XMSYCNX"
//	[ 8..11] num (uint32 big-endian)             e.g. 123456 -> 0x0001E240
//	[12..16] suffix (5 bytes, null-padded)       e.g. "GHIJK"
//	[17..19] padding 0x00 0x00 0x00
//
// China-region cameras use 7-character prefixes (e.g. "XMSYCNX-664931-PEPMU"),
// India-region cameras use 6 (e.g. "XMSYIN-..."). For a 6-byte prefix the
// encoding is byte-identical to the original 6+2-pad layout; longer prefixes
// borrow the former pad bytes, keeping num/suffix offsets fixed.
func buildP2PIDBlock(p2pID string) ([]byte, error) {
	parts := strings.Split(p2pID, "-")
	if len(parts) != 3 {
		return nil, errors.New("cs2 cloud: invalid p2p_id format")
	}
	prefix := parts[0]
	numStr := parts[1]
	suffix := parts[2]

	if len(prefix) > 8 {
		return nil, errors.New("cs2 cloud: p2p_id prefix too long")
	}
	if len(suffix) > 5 {
		return nil, errors.New("cs2 cloud: p2p_id suffix too long")
	}

	num, err := strconv.ParseUint(numStr, 10, 32)
	if err != nil {
		return nil, errors.New("cs2 cloud: invalid p2p_id number")
	}

	block := make([]byte, 20)
	copy(block[0:8], []byte(prefix))
	binary.BigEndian.PutUint32(block[8:12], uint32(num))
	copy(block[12:17], []byte(suffix))
	return block, nil
}

// buildCloudConnect builds the 0x20 connect-request message (40 bytes total:
// 4-byte header + 36-byte payload, made of the 20-byte p2p_id block and a
// 16-byte nonce/timestamp tail).
func buildCloudConnect(p2pID string, localIP net.IP, localPort uint16) ([]byte, error) {
	block, err := buildP2PIDBlock(p2pID)
	if err != nil {
		return nil, err
	}

	// Relay-validated format: block[0:20] + zeros[20:22] + BigEndian unix
	// timestamp at [22:26]. Any sockaddr bytes in the tail (family/port/IP)
	// flip the 0x21 status to ff000000 and no 0x40 ever arrives.
	payload := make([]byte, 36)
	copy(payload[0:20], block)
	binary.BigEndian.PutUint32(payload[22:26], uint32(time.Now().Unix()))

	msg := make([]byte, 4+36)
	msg[0] = magic
	msg[1] = msgCloudConnect
	binary.BigEndian.PutUint16(msg[2:4], 36)
	copy(msg[4:], payload)
	return msg, nil
}

// buildCloudPunch builds the 0x41 (msgPunchPkt) frame with the 20-byte
// p2p_id block as payload. In cloud-relay mode the camera silently drops
// the empty 4-byte punch used by the LAN handshake and only responds when
// the punch frame carries the p2p_id block (so the cam can identify which
// session the punch belongs to).
func buildCloudPunch(p2pID string) ([]byte, error) {
	block, err := buildP2PIDBlock(p2pID)
	if err != nil {
		return nil, err
	}

	msg := make([]byte, 4+20)
	msg[0] = magic
	msg[1] = msgPunchPkt
	binary.BigEndian.PutUint16(msg[2:4], 20)
	copy(msg[4:], block)
	return msg, nil
}

// cloudAuthUnknownBlock is the 16-byte payload at plaintext offset 20-35
// of the 0xF9 auth message. Captured verbatim from a Mi-Home iOS
// handshake; the byte pattern (sparse, small values) looks like protocol
// flags or channel constants rather than client-specific data, and
// transmitting it verbatim works against the relay and camera. Zeroing
// this block caused the camera to silently drop subsequent punch packets.
// Values not verified against a second account; treat as opaque.
var cloudAuthUnknownBlock = [16]byte{
	0x00, 0x00, 0x00, 0x06, 0x00, 0x14, 0x00, 0x01,
	0x00, 0x88, 0x00, 0x00, 0x7a, 0x00, 0x00, 0x00,
}

// buildCloudAuth builds the 0xF9 session-auth message (88 bytes total)
// by encrypting an 84-byte plaintext that carries the device_uid block,
// an opaque flags block and the client's own UDP address.
//
// Plaintext layout (84 bytes, verified by decrypting a captured 0xF9):
//
//	[ 0..19] device_uid     = encoded p2p_id (prefix + num_be + suffix)
//	[20..35] unknown        = 16-byte opaque flags/counter block
//	[36..51] local_address  = Xiaomi sockaddr-style: 2B family (00 00) +
//	                          2B port LE + 4B ipv4 reverse-LE + 8B pad
//	[52..67] wan_address    = same format; equal to local when the client
//	                          sits on a public IP without NAT
//	[68..83] device_address = zeros (the camera-side LAN address is
//	                          unknown to us; the relay reports the cam's
//	                          WAN address back in its 0x40 reply anyway)
//
// Zero-filling everything past device_uid produces a working relay
// response (0x21 ACK, 0x40 punch info) but the camera then ignores
// punches — likely because the cam validates the addresses against
// the source it sees on subsequent packets.
func buildCloudAuth(p2pID string, localIP net.IP, localPort uint16) ([]byte, error) {
	uidBlock, err := buildP2PIDBlock(p2pID)
	if err != nil {
		return nil, err
	}

	plain := make([]byte, 84)
	copy(plain[0:20], uidBlock)
	copy(plain[20:36], cloudAuthUnknownBlock[:])

	if v4 := localIP.To4(); v4 != nil && localPort != 0 {
		// local_addr [36..51]
		binary.LittleEndian.PutUint16(plain[38:40], localPort)
		plain[40] = v4[3]
		plain[41] = v4[2]
		plain[42] = v4[1]
		plain[43] = v4[0]
		// wan_addr [52..67] — identical to local for clients without
		// a NAT layer in front (e.g. a server with a public IP).
		binary.LittleEndian.PutUint16(plain[54:56], localPort)
		plain[56] = v4[3]
		plain[57] = v4[2]
		plain[58] = v4[1]
		plain[59] = v4[0]
	}

	// Post-submit findings from the PR author's Frida captures of the
	// Mi-Home Android app: plaintext byte 23 is 0x01 (not 0x06), and
	// bytes 28-29 carry a per-session sequence ID (not 0x0088).
	plain[23] = 0x01
	binary.BigEndian.PutUint16(plain[28:30], uint16(time.Now().UnixNano()))

	cipher := encryptP2P(plain)

	msg := make([]byte, 4+len(cipher))
	msg[0] = magic
	msg[1] = msgCloudAuth
	binary.BigEndian.PutUint16(msg[2:4], uint16(len(cipher)))
	copy(msg[4:], cipher)
	return msg, nil
}

func buildRelayMediaAuth(p2pID string, localIP net.IP, localPort uint16, wanIP net.IP, wanPort uint16, mediaIP net.IP, mediaPort uint16, sessionID uint32, connectMs uint16) ([]byte, error) {
	uidBlock, err := buildP2PIDBlock(p2pID)
	if err != nil {
		return nil, err
	}

	plain := make([]byte, 84)
	copy(plain[0:20], uidBlock)
	copy(plain[20:36], cloudAuthUnknownBlock[:])

	// Xiaomi's final F9 reports the SDK session handle and connection time.
	// Fresh captures increment the handle across direct sessions; 2 is not
	// a relay-media connection type, and the duration is not a random ID.
	binary.BigEndian.PutUint32(plain[20:24], sessionID)
	binary.BigEndian.PutUint16(plain[28:30], connectMs)

	// local_address [36..51]
	if v4 := localIP.To4(); v4 != nil && localPort != 0 {
		plain[36], plain[37] = 0x00, 0x02
		binary.LittleEndian.PutUint16(plain[38:40], localPort)
		plain[40] = v4[3]
		plain[41] = v4[2]
		plain[42] = v4[1]
		plain[43] = v4[0]
	}

	// wan_address [52..67]
	if wanIP == nil || wanPort == 0 {
		wanIP = localIP
		wanPort = localPort
	}
	if v4 := wanIP.To4(); v4 != nil && wanPort != 0 {
		plain[52], plain[53] = 0x00, 0x02
		binary.LittleEndian.PutUint16(plain[54:56], wanPort)
		plain[56] = v4[3]
		plain[57] = v4[2]
		plain[58] = v4[1]
		plain[59] = v4[0]
	}

	// device_address [68..83]: the chosen media session endpoint
	if v4 := mediaIP.To4(); v4 != nil && mediaPort != 0 {
		plain[68], plain[69] = 0x00, 0x02
		binary.LittleEndian.PutUint16(plain[70:72], mediaPort)
		plain[72] = v4[3]
		plain[73] = v4[2]
		plain[74] = v4[1]
		plain[75] = v4[0]
	}

	cipher := encryptP2P(plain)

	msg := make([]byte, 4+len(cipher))
	msg[0] = magic
	msg[1] = msgCloudAuth
	binary.BigEndian.PutUint16(msg[2:4], uint16(len(cipher)))
	copy(msg[4:], cipher)
	return msg, nil
}

var cloudSessionCounter atomic.Uint32

// registerCloudSession mirrors the F9 reports sent to every lookup relay
// after Xiaomi has received P2P-ready, before it authenticates on CH0.
// Use the observed WAN mapping and the actual responding peer, and keep
// subsequent command/media writes addressed to that peer.
func registerCloudSession(uc *udpConn, p2pID string, relays []*net.UDPAddr, localIP net.IP, localPort uint16, wanIP net.IP, wanPort uint16, peer *net.UDPAddr, sessionID uint32, started time.Time) (net.Conn, error) {
	ms := time.Since(started).Milliseconds()
	if ms > 65535 {
		ms = 65535
	}
	if ms < 0 {
		ms = 0
	}
	report, err := buildRelayMediaAuth(p2pID, localIP, localPort, wanIP, wanPort, peer.IP, uint16(peer.Port), sessionID, uint16(ms))
	if err == nil {
		for _, relay := range relays {
			if _, err = uc.UDPConn.WriteToUDP(report, relay); err != nil {
				break
			}
		}
	}
	if err == nil {
		err = uc.SetDeadline(time.Time{})
	}
	if err != nil {
		_ = uc.Close()
		return nil, fmt.Errorf("cs2 cloud: register session: %w", err)
	}
	uc.addr = peer
	if uc.route == "" {
		uc.route = directRoute(peer.IP)
	}
	return uc, nil
}

// detectOutboundIP returns the local IPv4 address the OS would use to
// reach dest. Uses Go's UDP-dial trick — no packet is sent, only the
// routing table is consulted. Returns nil on error, in which case
// buildCloudAuth leaves the address fields zeroed.
func detectOutboundIP(dest string) net.IP {
	conn, err := net.Dial("udp", net.JoinHostPort(dest, "1"))
	if err != nil {
		return nil
	}
	defer conn.Close()
	if u, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		return u.IP
	}
	return nil
}

// cloudHandshake performs the cs2 cloud-relay handshake against the
// Mi-Cloud relay at relayHost:32100. Steps:
//
//  1. Send 0x20 (connect request) and 0xF9 (encrypted session auth) to
//     the relay; the relay replies with 0x21 (ACK) and 0x40 (NAT-punch
//     info containing the camera's external address).
//  2. Switch the UDP socket's remote to the camera's address from 0x40
//     and send 0x41 (msgPunchPkt) carrying the p2p_id block.
//  3. Wait for 0x42 (P2P-ready UDP) from the camera and return.
//
// Cloud mode is UDP-only: TCP would require TCP hole-punching from both
// sides, which is not feasible behind typical NATs.
// i2-region relay cluster observed in Xiaomi Home captures (2026-09-06):
// the app dials every member so the camera's relay learns the session no
// matter which one the camera is registered on.
var i2Relays = []string{"35.200.188.130", "34.100.251.170", "35.200.206.254"}

func siblingRelays(relayHost string) []string {
	host := relayHost
	if h, _, err := net.SplitHostPort(relayHost); err == nil {
		host = h
	}
	for _, r := range i2Relays {
		if r == host {
			return i2Relays
		}
	}
	return []string{host}
}

func cloudHandshake(p2pID, relayHost string) (net.Conn, error) {
	return cloudHandshakeMode(p2pID, relayHost, false)
}

func cloudHandshakeMode(p2pID, relayHost string, relayOnly bool) (net.Conn, error) {
	return cloudHandshakeWithSource(p2pID, relayHost, relayOnly, nil)
}

func cloudHandshakeWithSource(p2pID, relayHost string, relayOnly bool, sourceIP net.IP) (net.Conn, error) {
	started := time.Now()
	sessionID := cloudSessionCounter.Add(1)
	udp, err := newUDPConnFrom(relayHost, 32100, sourceIP)
	if err != nil {
		return nil, err
	}

	uc := udp.(*udpConn)

	var localPort uint16
	if la, ok := uc.UDPConn.LocalAddr().(*net.UDPAddr); ok {
		localPort = uint16(la.Port)
	}
	localIP := sourceIP
	if localIP == nil {
		localIP = detectOutboundIP(relayHost)
	}
	relayAddrs := make([]*net.UDPAddr, 0, 4)
	for _, rip := range siblingRelays(relayHost) {
		relayAddrs = append(relayAddrs, &net.UDPAddr{IP: net.ParseIP(rip), Port: 32100})
	}

	req20, err := buildCloudConnect(p2pID, localIP, localPort)
	if err != nil {
		_ = udp.Close()
		return nil, err
	}
	reqF9, err := buildCloudAuth(p2pID, localIP, localPort)
	if err != nil {
		_ = udp.Close()
		return nil, err
	}

	block, berr := buildP2PIDBlock(p2pID)
	if berr != nil {
		_ = udp.Close()
		return nil, berr
	}
	req67 := make([]byte, 0, 24)
	req67 = append(req67, magic, 0x67, 0x00, 0x14)
	req67 = append(req67, block...)

	ping := []byte{magic, 0x00, 0x00, 0x00}

	fmt.Printf("cs2: cloud lookup started relays=%d\n", len(relayAddrs))
	// ---- Phase A: ping + 0x20 burst to EVERY relay (app-verified) ----
	for _, ra := range relayAddrs {
		uc.addr = ra
		_, _ = uc.Write(ping)
	}
	for _, ra := range relayAddrs {
		uc.addr = ra
		if _, err = uc.Write(req20); err != nil {
			_ = udp.Close()
			return nil, fmt.Errorf("cs2 cloud: send 0x20: %w", err)
		}
	}

	buf := make([]byte, 1500)
	var natInfo []byte
	lanPunch, lanPunchErr := buildCloudPunch(p2pID)
	if lanPunchErr != nil {
		_ = udp.Close()
		return nil, lanPunchErr
	}
	// Every public address the relays reported for the camera.
	var camPubs []*net.UDPAddr
	// The camera's LAN addresses. Reachable when the camera shares Argus's
	// LAN (the gate); otherwise the punches go nowhere.
	var camLAN []*net.UDPAddr
	var mediaToks []handoffTok
	var wanIP net.IP
	var wanPort uint16
	finish := func(peer *net.UDPAddr) (net.Conn, error) {
		return registerCloudSession(uc, p2pID, relayAddrs, localIP, localPort, wanIP, wanPort, peer, sessionID, started)
	}
	// Fail fast and let a fresh attempt (new socket, new NAT port) try
	// again: Xiaomi Home has its punch info in 40 ms (PCAPdroid 2026-10-01).
	deadline := time.Now().Add(10 * time.Second)
	lastResend := time.Now()
	sent67 := false

	collect := func(n int) {
		if n >= 4 && buf[0] == magic {
			switch buf[1] {
			case 0x40, 0x82, 0x69, 0x01, 0x21, 0x84, 0x28, 0x71, 0x73, 0x81:
				fmt.Printf("cs2: handshake message type=%02x length=%d\n", buf[1], n)
			}
		}
		if n < 4 || buf[0] != magic {
			return
		}
		switch buf[1] {
		case 0x01:
			if n >= 12 {
				wanPort = binary.LittleEndian.Uint16(buf[6:8])
				wanIP = net.IPv4(buf[11], buf[10], buf[9], buf[8])
				fmt.Printf("cs2 dbg rx 0x01: STUN mapped wan=%s:%d\n", wanIP, wanPort)
			}
		case msgNatPunch:
			if n >= 12 {
				port := int(binary.LittleEndian.Uint16(buf[6:8]))
				ip := net.IPv4(buf[11], buf[10], buf[9], buf[8])
				fmt.Printf("cs2 dbg rx 0x40: %s:%d (private=%v)\n", ip, port, ip.IsPrivate())
				if !ip.IsPrivate() && !ip.IsLoopback() && ip.To4() != nil {
					seen := false
					for _, a := range camPubs {
						if a.IP.Equal(ip) && a.Port == port {
							seen = true
						}
					}
					if !seen {
						camPubs = append(camPubs, &net.UDPAddr{IP: ip, Port: port})
					}
					natInfo = make([]byte, n)
					copy(natInfo, buf[:n])
				} else if natInfo == nil {
					natInfo = make([]byte, n)
					copy(natInfo, buf[:n])
				}
				if !relayOnly && ip.IsPrivate() && ip.To4() != nil {
					seen := false
					for _, a := range camLAN {
						if a.IP.Equal(ip) && a.Port == port {
							seen = true
						}
					}
					if !seen {
						camLAN = append(camLAN, &net.UDPAddr{IP: ip, Port: port})
						// Punch the LAN at once: on the same LAN this is the
						// whole connection (Xiaomi Home: video in 0.08 s).
						for dp := -3; dp <= 3; dp++ {
							uc.addr = &net.UDPAddr{IP: ip, Port: port + dp}
							_, _ = uc.Write(lanPunch)
						}
					}
				}
			}
		case msgMediaHandoff:
			// each 0x82 pairs a relay-media endpoint with a 4-byte session
			// token in its tail — the 0x83 punch must echo that token
			if n >= 16 {
				var tk [4]byte
				copy(tk[:], buf[n-4:n])
				dup := false
				for _, e := range mediaToks {
					if e.token == tk {
						dup = true
						break
					}
				}
				if !dup {
					port := binary.LittleEndian.Uint16(buf[6:8])
					ip := net.IPv4(buf[11], buf[10], buf[9], buf[8])
					mediaToks = append(mediaToks, handoffTok{addr: &net.UDPAddr{IP: ip, Port: int(port)}, token: tk})
				}
			}
		}
	}

	// ---- Phase B: wait for 0x40, resend 0x20 (app resends x9), 0x67 x3 ----
	for natInfo == nil {
		if time.Now().After(deadline) {
			_ = udp.Close()
			return nil, fmt.Errorf("cs2 cloud: timeout waiting for 0x40 NAT-punch info")
		}
		if time.Since(lastResend) > 1*time.Second {
			for i := 0; i < 3; i++ {
				_, _ = uc.Write(req20)
			}
			lastResend = time.Now()
		}
		_ = uc.UDPConn.SetReadDeadline(time.Now().Add(1 * time.Second))
		n, _, err := uc.UDPConn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			_ = udp.Close()
			return nil, fmt.Errorf("cs2 cloud: read relay: %w", err)
		}
		collect(n)
		if natInfo != nil && !sent67 {
			sent67 = true
			// app: 0x20 resend burst right after the punch-infos, then 0x67 x3
			for i := 0; i < 3; i++ {
				_, _ = uc.Write(req20)
			}
			for i := 0; i < 3; i++ {
				_, _ = uc.Write(req67)
				time.Sleep(30 * time.Millisecond)
			}
		}
	}

	if len(natInfo) < 12 {
		_ = udp.Close()
		return nil, fmt.Errorf("cs2 cloud: 0x40 too short (%d bytes)", len(natInfo))
	}
	camPort := binary.LittleEndian.Uint16(natInfo[6:8])
	camIP := net.IPv4(natInfo[11], natInfo[10], natInfo[9], natInfo[8])
	camAddr := &net.UDPAddr{IP: camIP, Port: int(camPort)}

	punch, err := buildCloudPunch(p2pID)
	if err != nil {
		_ = udp.Close()
		return nil, err
	}
	// latestCamAddr re-parses the newest 0x40; sweepCam punches the camera's
	// public address across port±3 (LAN addresses can't route from the server)
	latestCamAddr := func() *net.UDPAddr {
		if len(natInfo) < 12 {
			return camAddr
		}
		return &net.UDPAddr{
			IP:   net.IPv4(natInfo[11], natInfo[10], natInfo[9], natInfo[8]),
			Port: int(binary.LittleEndian.Uint16(natInfo[6:8])),
		}
	}
	sweepCam := func() {
		if relayOnly {
			return
		}
		targets := camPubs
		if ca := latestCamAddr(); len(targets) == 0 &&
			!ca.IP.IsPrivate() && !ca.IP.IsLoopback() && ca.IP.To4() != nil {
			targets = []*net.UDPAddr{ca}
		}
		targets = append(append([]*net.UDPAddr{}, targets...), camLAN...)
		for _, ca := range targets {
			for dp := -3; dp <= 3; dp++ {
				uc.addr = &net.UDPAddr{IP: ca.IP, Port: ca.Port + dp}
				_, _ = uc.Write(punch)
			}
		}
	}

	// ---- Phase C: fast collect 0x82 endpoints while racing direct punch ----
	// Xiaomi Home's direct punch succeeds within ~50 ms; overlap direct
	// punches briefly (350ms, or 150ms for relayOnly) and start relay-forwarded
	// punches early so symmetric-NAT cameras enter Phase E without a 1.5s sleep.
	sweepCam()
	for _, ra := range relayAddrs {
		uc.addr = ra
		_, _ = uc.Write(punch)
	}
	waitPhaseC := 350 * time.Millisecond
	if relayOnly {
		waitPhaseC = 150 * time.Millisecond
	}
	cEnd := time.Now().Add(waitPhaseC)
	lastSweep := time.Now()
	for time.Now().Before(cEnd) {
		if time.Since(lastSweep) > 150*time.Millisecond {
			sweepCam()
			lastSweep = time.Now()
		}
		_ = uc.UDPConn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		n, from, err := uc.UDPConn.ReadFromUDP(buf)
		if err == nil {
			collect(n)
			if !relayOnly && n >= 4 && buf[0] == magic && from != nil {
				if buf[1] == msgP2PRdyUDP {
					fmt.Printf("cs2 dbg direct punch SUCCESS (early) from %s\n", from)
					return finish(from)
				}
				if buf[1] == msgPunchPkt {
					fmt.Printf("cs2 dbg rx msgPunchPkt early from %s\n", from)
					uc.addr = from
					_, _ = uc.Write(punch)
					_, _ = uc.Write([]byte{magic, msgP2PRdyUDP, 0x00, 0x00})
				}
			}
		}
	}

	// ---- Phase E: relay-media session (app-exact, PCAPdroid 2026-09-06) ----
	// The 0x83 punch must ECHO the per-0x82 session token; a random nonce is
	// ignored by relay-media. Choreography: 0x70 hello to every endpoint,
	// first 0x71 responder is chosen, 0x72 to it, 0x73 {nonce, port},
	// 0x80 introduce x5 to the relay (block17 + zeros4 + 0x02 + portLE +
	// ipREV + zeros8 + nonce4) tells the camera where the session lives,
	// 0x84/0x28 arrive from the session server on an ephemeral port, echo the
	// 0x28 (flag byte -> 02), then 0xF9 auth x3 to the relay. The p2p block
	// is 17 bytes, so the punch payload = token4 + block17 + zeros7 = 0x1C.
	if len(mediaToks) > 0 {
		punchTokens := func() {
			toks := mediaToks
			if len(toks) > 12 {
				toks = toks[len(toks)-12:]
			}
			for _, tk := range toks {
				p83 := make([]byte, 0, 32)
				p83 = append(p83, magic, msgMediaPunch, 0x00, 0x1C)
				p83 = append(p83, tk.token[:]...)
				p83 = append(p83, block[:17]...) // block17: block20 minus 3 pad zeros
				p83 = append(p83, 0, 0, 0, 0, 0, 0, 0)
				uc.addr = tk.addr
				for i := 0; i < 4; i++ {
					_, _ = uc.Write(p83)
				}
			}
		}
		punchTokens()
		for _, tk := range mediaToks {
			uc.addr = tk.addr
			_, _ = uc.Write([]byte{magic, 0x70, 0x00, 0x00})
		}

		relaySeen := make(map[string]*net.UDPAddr, len(relayAddrs))
		for _, ra := range relayAddrs {
			relaySeen[ra.String()] = ra
		}
		var chosen *net.UDPAddr
		var sessNonce [4]byte
		var sessPort uint16
		got73 := false
		stageEnd := time.Now().Add(600 * time.Millisecond)
		for time.Now().Before(stageEnd) && chosen == nil {
			_ = uc.UDPConn.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
			n, from, err := uc.UDPConn.ReadFromUDP(buf)
			if err != nil {
				continue
			}
			collect(n)
			if n >= 4 && buf[0] == magic && from != nil {
				if buf[1] == 0x71 {
					chosen = from
				} else if !relayOnly && buf[1] == msgP2PRdyUDP {
					fmt.Printf("cs2 dbg direct punch SUCCESS (stage 1) from %s\n", from)
					return finish(from)
				} else if !relayOnly && buf[1] == msgPunchPkt {
					uc.addr = from
					_, _ = uc.Write(punch)
					_, _ = uc.Write([]byte{magic, msgP2PRdyUDP, 0x00, 0x00})
				}
			}
		}
		if chosen == nil {
			chosen = mediaToks[0].addr
		}
		uc.addr = chosen
		_, _ = uc.Write([]byte{magic, 0x72, 0x00, 0x00})
		stageEnd = time.Now().Add(800 * time.Millisecond)
		for time.Now().Before(stageEnd) && !got73 {
			_ = uc.UDPConn.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
			n, from, err := uc.UDPConn.ReadFromUDP(buf)
			if err != nil {
				continue
			}
			collect(n)
			if n >= 4 && buf[0] == magic && from != nil {
				if n >= 12 && buf[1] == 0x73 && from.IP.Equal(chosen.IP) && from.Port == chosen.Port {
					copy(sessNonce[:], buf[4:8])
					sessPort = binary.BigEndian.Uint16(buf[8:10])
					got73 = true
					fmt.Printf("cs2: relay session endpoint=%s port=%d\n", chosen, sessPort)
				} else if !relayOnly && buf[1] == msgP2PRdyUDP {
					fmt.Printf("cs2 dbg direct punch SUCCESS (stage 2) from %s\n", from)
					return finish(from)
				} else if !relayOnly && buf[1] == msgPunchPkt {
					uc.addr = from
					_, _ = uc.Write(punch)
					_, _ = uc.Write([]byte{magic, msgP2PRdyUDP, 0x00, 0x00})
				}
			}
		}

		var intro []byte
		var sessAddr *net.UDPAddr
		var p83Sess []byte
		if got73 {
			ip4 := chosen.IP.To4()
			intro = make([]byte, 0, 44)
			intro = append(intro, magic, 0x80, 0x00, 0x28)
			intro = append(intro, block[:17]...) // block17: payload must total 40B
			intro = append(intro, 0, 0, 0, 0)
			intro = append(intro, 0x02)
			var pl [2]byte
			binary.LittleEndian.PutUint16(pl[:], sessPort)
			intro = append(intro, pl[:]...)
			intro = append(intro, ip4[3], ip4[2], ip4[1], ip4[0])
			intro = append(intro, 0, 0, 0, 0, 0, 0, 0, 0)
			intro = append(intro, sessNonce[:]...)

			sessAddr = &net.UDPAddr{IP: chosen.IP, Port: int(sessPort)}
			p83Sess = make([]byte, 0, 32)
			p83Sess = append(p83Sess, magic, msgMediaPunch, 0x00, 0x1C)
			p83Sess = append(p83Sess, sessNonce[:]...)
			p83Sess = append(p83Sess, block[:17]...)
			p83Sess = append(p83Sess, 0, 0, 0, 0, 0, 0, 0)

			fmt.Printf("cs2: relay introduction relays=%d endpoint=%s port=%d\n", len(relaySeen), chosen, sessPort)
			for _, ra := range relaySeen {
				uc.addr = ra
				for i := 0; i < 5; i++ {
					_, _ = uc.Write(intro)
				}
			}
			uc.addr = sessAddr
			for i := 0; i < 10; i++ {
				_, _ = uc.Write(p83Sess)
			}
		}

		var sessFrom *net.UDPAddr
		var sessExpiry time.Time
		pEnd := time.Now().Add(5 * time.Second)
		_ = udp.SetDeadline(time.Now().Add(6 * time.Second))
		var lastPunch, lastSessPunch, lastIntro, last67, last41 time.Time
		for time.Now().Before(pEnd) {
			if time.Since(lastPunch) > 1500*time.Millisecond {
				punchTokens()
				lastPunch = time.Now()
			}
			if sessAddr != nil && p83Sess != nil && time.Since(lastSessPunch) > 250*time.Millisecond {
				uc.addr = sessAddr
				for i := 0; i < 4; i++ {
					_, _ = uc.Write(p83Sess)
				}
				lastSessPunch = time.Now()
			}
			if time.Since(last41) > 500*time.Millisecond {
				// relay-forwarded punches: the camera only escalates to
				// relay-media after these reach it and its replies to us fail
				for _, ra := range relaySeen {
					uc.addr = ra
					_, _ = uc.Write(punch)
				}
				sweepCam()
				last41 = time.Now()
			}
			if time.Since(last67) > 2500*time.Millisecond {
				for _, ra := range relaySeen {
					uc.addr = ra
					_, _ = uc.Write(req67)
				}
				last67 = time.Now()
			}
			if intro != nil && time.Since(lastIntro) > 2000*time.Millisecond {
				fmt.Printf("cs2 dbg tx80: relays=%d chosen=%s sessPort=%d\n", len(relaySeen), chosen, sessPort)
				for _, ra := range relaySeen {
					uc.addr = ra
					for i := 0; i < 5; i++ {
						_, _ = uc.Write(intro)
					}
				}
				lastIntro = time.Now()
			}
			_ = uc.UDPConn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			n, from, err := uc.UDPConn.ReadFromUDP(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					if sessFrom != nil && time.Now().After(sessExpiry) {
						break
					}
					continue
				}
				break
			}
			collect(n)
			if from.Port == 32100 {
				if _, ok := relaySeen[from.String()]; !ok {
					relaySeen[from.String()] = from
					fmt.Printf("cs2 dbg relay seen %s\n", from)
				}
			}
			if n < 4 || buf[0] != magic || from == nil {
				continue
			}
			switch buf[1] {
			case msgPunchPkt:
				if relayOnly {
					continue
				}
				fmt.Printf("cs2 dbg rx msgPunchPkt from %s, echoing punch and sending msgP2PRdyUDP\n", from)
				uc.addr = from
				_, _ = uc.Write(punch)
				_, _ = uc.Write([]byte{magic, msgP2PRdyUDP, 0x00, 0x00})
			case msgP2PRdyUDP:
				if relayOnly {
					continue
				}
				fmt.Printf("cs2 dbg direct punch SUCCESS from %s\n", from)
				return finish(from)
			case 0x81:
				fmt.Printf("cs2 dbg rx 0x81 ACK from %s\n", from)
				if sessAddr != nil && p83Sess != nil {
					uc.addr = sessAddr
					for i := 0; i < 8; i++ {
						_, _ = uc.Write(p83Sess)
					}
				}
			case msgMediaPunchAck, 0x28:
				if sessFrom == nil {
					sessFrom = from
					directGrace := 400 * time.Millisecond
					if relayOnly {
						directGrace = 0
					}
					sessExpiry = time.Now().Add(directGrace)
					fmt.Printf("cs2 dbg rx mediaPunchAck/0x28 from %s, setting %v direct punch window (%d cam addrs)\n", from, directGrace, len(camPubs))
					sweepCam()
				}
				if buf[1] == 0x28 && n >= 52 && buf[5] == 0x02 {
					peerPort := binary.LittleEndian.Uint16(buf[46:48])
					peerIP := net.IPv4(buf[51], buf[50], buf[49], buf[48])
					if !relayOnly && !peerIP.IsPrivate() && !peerIP.IsLoopback() && peerIP.To4() != nil && peerPort != 0 {
						peerAddr := &net.UDPAddr{IP: peerIP, Port: int(peerPort)}
						fmt.Printf("cs2 dbg 0x28 peer addr: %s, sweeping punches\n", peerAddr)
						for dp := -3; dp <= 3; dp++ {
							uc.addr = &net.UDPAddr{IP: peerIP, Port: int(peerPort) + dp}
							_, _ = uc.Write(punch)
						}
					}
				}
				if buf[1] == 0x28 && n >= 6 {
					echo := make([]byte, n)
					copy(echo, buf[:n])
					echo[5] = 0x02
					if n >= 64 {
						copy(echo[60:64], []byte{0xfe, 0xff, 0xff, 0xff})
					}
					if n >= 84 && localPort != 0 && localIP != nil {
						echo[68], echo[69] = 0x00, 0x02
						binary.LittleEndian.PutUint16(echo[70:72], localPort)
						if v4 := localIP.To4(); v4 != nil {
							echo[72], echo[73], echo[74], echo[75] = v4[3], v4[2], v4[1], v4[0]
						}
					}
					uc.addr = sessFrom
					_, _ = uc.Write(echo)
				}
			}
			if sessFrom != nil && time.Now().After(sessExpiry) {
				break
			}
		}
		if sessFrom != nil {
			fmt.Printf("cs2: relay-media connected peer=%s\n", sessFrom)
			uc.route = "relay"
			return finish(sessFrom)
		}
		fmt.Printf("cs2 cloud: relay-media session failed (tokens=%d got73=%v relays=%d)\n", len(mediaToks), got73, len(relaySeen))
	}

	// ---- Phase D: legacy direct punch (punchable cameras) — but keep
	// collecting 0x82 handoffs meanwhile; the camera may only register
	// with relay-media seconds after waking. ----
	if !relayOnly {
		uc.addr = camAddr
		_ = uc.UDPConn.SetReadDeadline(time.Time{})
		_ = udp.SetDeadline(time.Now().Add(6 * time.Second))
		if _, err = uc.Write(reqF9); err != nil {
			_ = udp.Close()
			return nil, fmt.Errorf("cs2 cloud: send 0xF9: %w", err)
		}
		sweepCam()
		var directPeer *net.UDPAddr
		p2 := time.Now().Add(4 * time.Second)
		var lastPunch time.Time
		for time.Now().Before(p2) {
			if time.Since(lastPunch) > 500*time.Millisecond {
				sweepCam()
				lastPunch = time.Now()
			}
			_ = uc.UDPConn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			n, from, err := uc.UDPConn.ReadFromUDP(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				break
			}
			collect(n)
			if n >= 4 && buf[0] == magic && from != nil {
				if buf[1] == msgPunchPkt {
					fmt.Printf("cs2 dbg phase D rx msgPunchPkt, echoing punch\n")
					uc.addr = from
					_, _ = uc.Write(punch)
					_, _ = uc.Write([]byte{magic, msgP2PRdyUDP, 0x00, 0x00})
				} else if buf[1] == msgP2PRdyUDP {
					directPeer = from
					break
				}
			}
		}
		if directPeer != nil {
			return finish(directPeer)
		}

	}

	// ---- Phase F: legacy punch through the relay (proven path for punchable
	// cameras) — falls through to the relay-media handoff on failure ----
	uc.addr = &net.UDPAddr{IP: net.ParseIP(relayHost), Port: 32100}
	_ = udp.SetDeadline(time.Now().Add(5 * time.Second))
	relayOK := false
	if _, err = uc.Write(reqF9); err == nil {
		res2, perr := uc.WriteUntil(punch, func(res []byte) bool {
			return res[1] == msgP2PRdyUDP || res[1] == msgPunchPkt
		})
		if perr == nil {
			if res2[1] == msgPunchPkt {
				_, err = uc.WriteUntil(res2, func(res []byte) bool {
					return res[1] == msgP2PRdyUDP
				})
				relayOK = err == nil
			} else {
				relayOK = true
			}
		}
	}
	if relayOK {
		uc.route = "relay"
		return finish(uc.addr)
	}
	fmt.Printf("cs2 cloud: relay punch failed, trying relay-media handoff\n")

	_ = udp.Close()
	return nil, fmt.Errorf("cs2 cloud: all punch paths failed")
}

type Conn struct {
	net.Conn
	wireGate            chan struct{}
	lifetime            context.Context
	stop                context.CancelFunc
	deadlineMu          sync.Mutex
	writeDeadline       time.Time
	activeWriteDeadline time.Time
	isTCP               bool
	options             TransportOptions
	initOnce            sync.Once
	done                chan struct{}
	errMu               sync.Mutex
	err                 error
	seqCh0              uint16
	seqCh3              uint16
	packetMu            sync.Mutex
	channelsMu          sync.RWMutex
	channels            [4]*dataChannel
	cmdMu               sync.Mutex
	cmdAck              atomic.Pointer[commandAck]
	rdtMu               sync.Mutex
	rdt                 *RDTChannel
	rdtAck              atomic.Pointer[commandAck]
	statsMu             sync.Mutex
	mediaAcks           *mediaAckBatch
	closeOnce           sync.Once
	closeErr            error
	punchMu             sync.Mutex
	lastPunch           time.Time
	readyBlock          []byte
}

func (c *Conn) initialize() {
	c.initOnce.Do(func() {
		c.done = make(chan struct{})
		c.wireGate = make(chan struct{}, 1)
		c.lifetime, c.stop = context.WithCancel(context.Background())
		c.options, _ = c.options.normalized()
		if v := c.channels[2]; v != nil {
			v.live = true
			v.gapTimeout = c.options.GapTimeout
		}
	})
}

func (c *Conn) channel(ch byte) *dataChannel {
	c.channelsMu.RLock()
	defer c.channelsMu.RUnlock()
	if int(ch) >= len(c.channels) {
		return nil
	}
	return c.channels[ch]
}

func (c *Conn) fail(err error) {
	c.errMu.Lock()
	if c.err == nil {
		c.err = err
	}
	c.errMu.Unlock()
}

// Writes share a cancellable gate so a CH1 deadline cannot expire a concurrent
// CH0/CH2 write. Every socket write has a finite bound, including TCP stalls.
func (c *Conn) write(ctx context.Context, b []byte) (int, error) {
	return c.writeWire(ctx, b, false)
}
func (c *Conn) Write(b []byte) (int, error) { return c.write(context.Background(), b) }
func (c *Conn) writeWire(ctx context.Context, b []byte, closing bool) (int, error) {
	c.initialize()
	op, cancel := context.WithCancel(ctx)
	defer cancel()
	var stop func() bool
	if !closing {
		stop = context.AfterFunc(c.lifetime, cancel)
		defer stop()
	}
	if err := op.Err(); err != nil {
		return 0, err
	}
	select {
	case c.wireGate <- struct{}{}:
	case <-op.Done():
		return 0, op.Err()
	}
	defer func() { <-c.wireGate }()
	if err := op.Err(); err != nil {
		return 0, err
	}
	deadline := time.Now().Add(time.Second)
	if d, ok := op.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	c.deadlineMu.Lock()
	c.activeWriteDeadline = deadline
	if !closing && !c.writeDeadline.IsZero() && c.writeDeadline.Before(deadline) {
		deadline = c.writeDeadline
	}
	err := c.Conn.SetWriteDeadline(deadline)
	c.deadlineMu.Unlock()
	if err != nil {
		c.deadlineMu.Lock()
		c.activeWriteDeadline = time.Time{}
		c.deadlineMu.Unlock()
		return 0, err
	}
	interrupted := make(chan struct{})
	interrupt := context.AfterFunc(op, func() {
		c.deadlineMu.Lock()
		_ = c.Conn.SetWriteDeadline(time.Now())
		c.deadlineMu.Unlock()
		close(interrupted)
	})
	n, err := c.Conn.Write(b)
	if !interrupt() {
		<-interrupted
	}
	c.deadlineMu.Lock()
	c.activeWriteDeadline = time.Time{}
	_ = c.Conn.SetWriteDeadline(c.writeDeadline)
	c.deadlineMu.Unlock()
	if op.Err() != nil {
		return n, op.Err()
	}
	if err == nil && n != len(b) {
		err = io.ErrShortWrite
	}
	return n, err
}
func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	c.writeDeadline = t
	if !c.activeWriteDeadline.IsZero() && (t.IsZero() || c.activeWriteDeadline.Before(t)) {
		t = c.activeWriteDeadline
	}
	return c.Conn.SetWriteDeadline(t)
}
func (c *Conn) SetDeadline(t time.Time) error {
	if err := c.Conn.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

type handoffTok struct {
	addr  *net.UDPAddr
	token [4]byte
}

const (
	magic            = 0xF1
	magicDrw         = 0xD1
	magicTCP         = 0x68
	msgCloudConnect  = 0x20 // cs2 cloud-relay: client -> relay, session request via p2p_id
	msgCloudAck      = 0x21 // cs2 cloud-relay: relay -> client, ACK for 0x20
	msgLanSearch     = 0x30
	msgNatPunch      = 0x40 // cs2 cloud-relay: relay -> peer, NAT-punch addresses
	msgPunchPkt      = 0x41
	msgP2PRdyUDP     = 0x42
	msgP2PRdyTCP     = 0x43
	msgDrw           = 0xD0
	msgDrwAck        = 0xD1
	msgPing          = 0xE0
	msgPong          = 0xE1
	msgMediaProbeAck = 0x71
	msgMediaHandoff  = 0x82
	msgMediaPunch    = 0x83
	msgMediaPunchAck = 0x84
	msgClose         = 0xF0
	msgCloseAck      = 0xF1
	msgCloudAuth     = 0xF9 // cs2 cloud-relay: client -> relay, encrypted session auth
)

func handshakeUntil(host, transport string, deadline time.Time) (net.Conn, error) {
	conn, err := newUDPConn(host, 32108)
	if err != nil {
		return nil, err
	}

	if err = conn.SetDeadline(deadline); err != nil {
		_ = conn.Close()
		return nil, err
	}

	req := []byte{magic, msgLanSearch, 0, 0}
	res, err := conn.(*udpConn).WriteUntilInterval(req, 150*time.Millisecond, func(res []byte) bool {
		return res[1] == msgPunchPkt
	})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	var msgUDP, msgTCP byte

	if transport == "" || transport == "udp" {
		msgUDP = msgP2PRdyUDP
	}
	if transport == "" || transport == "tcp" {
		msgTCP = msgP2PRdyTCP
	}

	res, err = conn.(*udpConn).WriteUntilInterval(res, 150*time.Millisecond, func(res []byte) bool {
		return res[1] == msgUDP || res[1] == msgTCP
	})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	_ = conn.SetDeadline(time.Time{})

	if res[1] == msgTCP {
		_ = conn.Close()
		//host := fmt.Sprintf("%d.%d.%d.%d:%d", b[31], b[30], b[29], b[28], uint16(b[27])<<8|uint16(b[26]))
		return newTCPConnUntil(conn.RemoteAddr().String(), deadline)
	}

	return conn, nil
}

func (c *Conn) worker() {
	c.initialize()
	udpDone := make(chan struct{})
	var udpWG sync.WaitGroup
	defer func() {
		close(udpDone)
		udpWG.Wait()
		// A failed reader must free the camera's session before reconnecting.
		// Otherwise streams.reconnect keeps this socket until a replacement
		// login succeeds, which can be refused while the old peer still exists.
		_ = c.Close()
		c.channelsMu.RLock()
		defer c.channelsMu.RUnlock()
		for _, channel := range c.channels {
			if channel != nil {
				channel.finish(c.Error())
			}
		}
	}()

	// UDP keepalive: NAT mappings and relay sessions expire without traffic.
	// Cameras pause output for IDR gaps and hiccups; without a periodic ping
	// the relay drops the mapping and the next read times out (seen on the
	// Billing camera). The official app pings roughly every second on TCP;
	// the captured UDP app traffic also pings about once a second. Keep this
	// shorter than the five-second media read deadline.
	var mediaAcks *mediaAckBatch
	if !c.isTCP {
		mediaAcks = &mediaAckBatch{writer: c}
		c.statsMu.Lock()
		c.mediaAcks = mediaAcks
		c.statsMu.Unlock()
		udpWG.Add(1)
		go func() {
			defer udpWG.Done()
			t := time.NewTicker(time.Second)
			defer t.Stop()
			gapTick := time.NewTicker(10 * time.Millisecond)
			defer gapTick.Stop()
			ackTick := time.NewTicker(c.options.ACKInterval)
			defer ackTick.Stop()
			for {
				select {
				case <-udpDone:
					_ = mediaAcks.Flush()
					return
				case now := <-gapTick.C:
					if err := c.channel(2).checkGap(now); err != nil {
						c.fail(err)
						_ = c.Close()
						return
					}
				case <-ackTick.C:
					if err := mediaAcks.Flush(); err != nil {
						c.fail(fmt.Errorf("cs2: media acknowledgement failed: %w", err))
						_ = c.Close()
						return
					}
				case <-t.C:
					_, _ = c.write(context.Background(), []byte{magic, msgPing, 0, 0})
				}
			}
		}()
	}

	var keepaliveTS time.Time // only for TCP
	statAt := time.Now()

	buf := make([]byte, 1200)

	for {
		if time.Since(statAt) >= 10*time.Second {
			statAt = time.Now()
			s := c.TransportStats()
			fmt.Printf("cs2 stats peer=%s route=%s ack_interval_ms=%d ack_datagrams=%d ack_entries=%d video=%+v\n", s.Peer, s.Route, s.ACKIntervalMS, s.ACKDatagrams, s.ACKEntries, s.Channels[2])
		}
		n, err := c.Conn.Read(buf)
		if err != nil {
			c.fail(fmt.Errorf("cs2: %w", err))
			return
		}
		if n < 4 || buf[0] != magic {
			continue
		}

		// 0  f1d0  magic
		// 2  005d  size = total size + 4
		// 4  d1    magic
		// 5  00    channel
		// 6  0000  seq
		switch buf[1] {
		case msgDrw:
			if n < 8 || buf[4] != magicDrw || int(binary.BigEndian.Uint16(buf[2:4])) != n-4 || c.channel(buf[5]) == nil {
				c.fail(errors.New("cs2: invalid data channel header"))
				return
			}
			ch := buf[5]
			channel := c.channel(ch)

			if c.isTCP {
				// For TCP we should send ping every second to keep connection alive.
				// Based on PCAP analysis: official Mi Home app sends PING every ~1s.
				if now := time.Now(); now.After(keepaliveTS) {
					_, _ = c.write(context.Background(), []byte{magic, msgPing, 0, 0})
					keepaliveTS = now.Add(time.Second)
				}

				err = channel.Push(buf[8:n])
			} else {
				var pushed int

				seqHI, seqLO := buf[6], buf[7]
				seq := uint16(seqHI)<<8 | uint16(seqLO)
				pushed, err = channel.PushSeq(seq, buf[8:n])

				if pushed >= 0 {
					channel.recordACK()
					// Only use unbatched immediate ACKs on LAN when no explicit ack_ms
					// batching interval is configured (high-RTT Wi-Fi LAN peers suffer
					// airtime collisions and duplicate floods under 150pps single ACKs).
					if ch == 2 {
						var ackErr error
						if c.useImmediateLANACK() {
							ack := []byte{magic, msgDrwAck, 0, 6, magicDrw, ch, 0, 1, seqHI, seqLO}
							_, ackErr = c.write(context.Background(), ack)
							mediaAcks.RecordImmediate()
						} else {
							ackErr = mediaAcks.Add(seq)
						}
						if err == nil {
							err = ackErr
						}
					} else {
						ack := []byte{magic, msgDrwAck, 0, 6, magicDrw, ch, 0, 1, seqHI, seqLO}
						_, ackErr := c.write(context.Background(), ack)
						if err == nil {
							err = ackErr
						}
					}
				}
			}

			if err != nil {
				if ch == 1 {
					channel.finish(err)
					c.rdtMu.Lock()
					if c.rdt != nil {
						c.rdt.cancel()
					}
					c.rdtMu.Unlock()
					continue
				}
				c.fail(fmt.Errorf("cs2: %w", err))
				return
			}

		case msgPing:
			_, _ = c.write(context.Background(), []byte{magic, msgPong, 0, 0})
		case 0x28:
			if n >= 6 {
				echo := make([]byte, n)
				copy(echo, buf[:n])
				echo[5] = 0x02
				if n >= 64 {
					copy(echo[60:64], []byte{0xfe, 0xff, 0xff, 0xff})
				}
				if n >= 84 {
					if u, ok := c.Conn.LocalAddr().(*net.UDPAddr); ok && u != nil {
						echo[68], echo[69] = 0x00, 0x02
						binary.LittleEndian.PutUint16(echo[70:72], uint16(u.Port))
						lip := u.IP
						if lip == nil || lip.IsUnspecified() {
							lip = detectOutboundIP("34.100.251.170")
						}
						if lip != nil {
							if v4 := lip.To4(); v4 != nil {
								echo[72], echo[73], echo[74], echo[75] = v4[3], v4[2], v4[1], v4[0]
							}
						}
					}
				}
				_, _ = c.write(context.Background(), echo)
			}
		case msgClose:
			_, _ = c.write(context.Background(), []byte{magic, msgCloseAck, 0, 0})
			c.fail(io.EOF)
			_ = c.close(false)
			return
		case msgP2PRdyUDP, msgP2PRdyTCP:
			// Xiaovv-family cameras (e.g. the Dingling N1, xiaovv.camera.fjcam6)
			// announce session readiness by repeating 0x42/0x43 frames that
			// carry their 20-byte p2p_id block (0x43 also embeds their
			// sockaddr, family/port/IP little-endian) and keep doing so until
			// the client answers with a 0x41 punch carrying the same block.
			// Without that block punch the camera never starts its media
			// engine, even though auth and transport ACKs all succeed.
			c.cacheReadyBlock(buf[:n])
			c.answerReadyPunch(buf[:n])
		case msgPunchPkt:
			// The camera also punches us with its p2p_id block. Per the
			// cloud-relay handshake pattern, answer with our own block punch
			// plus an empty 0x42 (UDP-ready) so the camera considers the
			// path established and starts streaming.
			c.answerCamPunch(buf[:n])
		case msgPong, msgCloseAck, msgMediaPunch, msgMediaPunchAck, msgMediaProbeAck, msgMediaHandoff, 0x81, 0x69: // skip it
		case msgDrwAck: // only for UDP
			c.acknowledgeCommand(buf[:n])
			c.acknowledgeRDT(buf[:n])
		default:
			fmt.Printf("cs2: unknown message type=%02x length=%d\n", buf[1], n)
		}
	}
}

func (c *Conn) Protocol() string {
	if c.isTCP {
		return "cs2+tcp"
	}
	return "cs2+udp"
}

// Close releases the remote CS2 session, not just the local UDP socket.
// Xiaomi Home sends F1 F0 on exit. Without it the camera can retain a ghost
// peer and reject the next authentication attempt with code 3.
func (c *Conn) Close() error { return c.close(true) }

func (c *Conn) close(notify bool) error {
	c.initialize()
	c.closeOnce.Do(func() {
		close(c.done)
		c.stop()
		if notify {
			// A media read timeout may also have expired SetDeadline's write
			// deadline. Give the close datagram its own small bounded window.
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			_, _ = c.writeWire(ctx, []byte{magic, msgClose, 0, 0}, true)
			cancel()
		}
		c.closeErr = c.Conn.Close()
	})
	return c.closeErr
}

func (c *Conn) Version() string {
	return "CS2"
}

func (c *Conn) Error() error {
	c.errMu.Lock()
	defer c.errMu.Unlock()
	if c.err != nil {
		return c.err
	}
	return io.EOF
}

// cacheReadyBlock stores the camera's 20-byte p2p_id block from its
// readiness frames for later punches.
func (c *Conn) cacheReadyBlock(frame []byte) {
	if len(frame) < 24 || frame[2] != 0x00 || frame[3] != 0x14 {
		return
	}
	c.punchMu.Lock()
	defer c.punchMu.Unlock()
	c.readyBlock = append(c.readyBlock[:0], frame[4:24]...)
}

// answerCamPunch replies to a camera punch with our block punch plus an
// empty 0x42 UDP-ready frame, mirroring the cloud handshake behaviour.
func (c *Conn) answerCamPunch(frame []byte) {
	if c.isTCP || len(frame) < 8 {
		return
	}
	now := time.Now()
	c.punchMu.Lock()
	if now.Before(c.lastPunch.Add(100 * time.Millisecond)) {
		c.punchMu.Unlock()
		return
	}
	c.lastPunch = now
	block := append([]byte(nil), c.readyBlock...)
	c.punchMu.Unlock()

	if len(block) != 20 {
		block = frame[4:]
		if len(block) > 20 {
			block = block[:20]
		}
	}
	if len(block) == 0 {
		return
	}
	punch := make([]byte, 0, 24)
	punch = append(punch, magic, msgPunchPkt, byte(len(block)>>8), byte(len(block)))
	punch = append(punch, block...)
	_, _ = c.write(context.Background(), punch)
	_, _ = c.write(context.Background(), []byte{magic, msgP2PRdyUDP, 0x00, 0x00})
}

// answerReadyPunch sends the block-carrying 0x41 punch the camera asks
// for with its repeated 0x42/0x43 readiness frames. Rate-limited to one
// punch per interval since the camera retries fast.
func (c *Conn) answerReadyPunch(frame []byte) {
	// frame: f1 42|43 00 14 <20-byte p2p_id block> [...]
	if c.isTCP || len(frame) < 24 || frame[2] != 0x00 || frame[3] != 0x14 {
		return
	}
	now := time.Now()
	c.punchMu.Lock()
	if now.Before(c.lastPunch.Add(100 * time.Millisecond)) {
		c.punchMu.Unlock()
		return
	}
	c.lastPunch = now
	c.punchMu.Unlock()

	punch := make([]byte, 0, 24)
	punch = append(punch, magic, msgPunchPkt, 0x00, 0x14)
	punch = append(punch, frame[4:24]...)
	_, _ = c.write(context.Background(), punch)
}

func (c *Conn) ReadCommand() (cmd uint32, data []byte, err error) {
	buf, ok := c.channel(0).Pop()
	if !ok {
		return 0, nil, c.Error()
	}
	if len(buf) < 4 {
		return 0, nil, errors.New("cs2: short command frame")
	}
	cmd = binary.LittleEndian.Uint32(buf)
	data = buf[4:]
	return
}

func (c *Conn) WriteCommand(cmd uint32, data []byte) error {
	if len(data) > 1184 {
		return ErrFrameSize
	}
	c.initialize()
	c.cmdMu.Lock()
	defer c.cmdMu.Unlock()

	seq := c.seqCh0
	req := marshalCmd(0, seq, cmd, data)
	c.seqCh0++

	if c.isTCP {
		_, err := c.write(context.Background(), req)
		return err
	}

	ack := &commandAck{seq: seq, done: make(chan struct{})}
	c.cmdAck.Store(ack)
	defer c.cmdAck.CompareAndSwap(ack, nil)
	timeout := time.NewTicker(400 * time.Millisecond)
	defer timeout.Stop()
	for attempt := 0; attempt < 12; attempt++ {
		if _, err := c.write(context.Background(), req); err != nil {
			return err
		}
		select {
		case <-ack.done:
			return nil
		case <-c.done:
			return c.Error()
		case <-timeout.C:
		}
	}
	return fmt.Errorf("cs2: can't send command %d", cmd)
}

type commandAck struct {
	seq  uint16
	done chan struct{}
	once sync.Once
}

func (c *Conn) acknowledgeCommand(b []byte) {
	acknowledgeChannel(b, 0, c.cmdAck.Load())
}

type mediaAckBatch struct {
	writer             io.Writer
	mu                 sync.Mutex
	seqs               []uint16
	firstAt            time.Time
	datagrams, entries int64
	maxDelay           time.Duration
}

func (a *mediaAckBatch) RecordImmediate() {
	a.mu.Lock()
	a.datagrams++
	a.entries++
	a.mu.Unlock()
}

func (a *mediaAckBatch) Add(seq uint16) error { return a.addAt(seq, time.Now()) }
func (a *mediaAckBatch) addAt(seq uint16, now time.Time) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.seqs) == 0 {
		a.firstAt = now
	}
	a.seqs = append(a.seqs, seq)
	if len(a.seqs) >= 17 {
		return a.flushAt(now)
	}
	return nil
}

func (a *mediaAckBatch) Flush() error { return a.flushAtTime(time.Now()) }
func (a *mediaAckBatch) flushAtTime(now time.Time) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.flushAt(now)
}

func (a *mediaAckBatch) flushAt(now time.Time) error {
	if len(a.seqs) == 0 {
		return nil
	}
	b := make([]byte, 8+2*len(a.seqs))
	b[0], b[1], b[4], b[5] = magic, msgDrwAck, magicDrw, 2
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)-4))
	binary.BigEndian.PutUint16(b[6:8], uint16(len(a.seqs)))
	for i, seq := range a.seqs {
		binary.BigEndian.PutUint16(b[8+2*i:], seq)
	}
	if _, err := a.writer.Write(b); err != nil {
		return err
	}
	a.datagrams++
	a.entries += int64(len(a.seqs))
	if delay := now.Sub(a.firstAt); delay > a.maxDelay {
		a.maxDelay = delay
	}
	a.seqs = a.seqs[:0]
	return nil
}

const hdrSize = 32

func (c *Conn) ReadPacket() (hdr, payload []byte, err error) {
	data, ok := c.channel(2).Pop()
	if !ok {
		return nil, nil, c.Error()
	}
	if len(data) < hdrSize {
		return nil, nil, errors.New("cs2: short media frame")
	}
	return data[:hdrSize], data[hdrSize:], nil
}

func (c *Conn) WritePacket(hdr, payload []byte) error {
	if len(hdr) != hdrSize || len(payload) > 1156 {
		return ErrFrameSize
	}
	c.packetMu.Lock()
	defer c.packetMu.Unlock()
	const offset = 12

	n := hdrSize + uint32(len(payload))
	req := make([]byte, n+offset)
	req[0] = magic
	req[1] = msgDrw
	binary.BigEndian.PutUint16(req[2:], uint16(n+8))

	req[4] = magicDrw
	req[5] = 3 // channel
	binary.BigEndian.PutUint16(req[6:], c.seqCh3)
	c.seqCh3++
	binary.BigEndian.PutUint32(req[8:], n)
	copy(req[offset:], hdr)
	copy(req[offset+hdrSize:], payload)

	_, err := c.write(context.Background(), req)
	return err
}

func marshalCmd(channel byte, seq uint16, cmd uint32, payload []byte) []byte {
	size := len(payload)
	req := make([]byte, 4+4+4+4+size)

	// 1. message header (4 bytes)
	req[0] = magic
	req[1] = msgDrw
	binary.BigEndian.PutUint16(req[2:], uint16(4+4+4+size))

	// 2. drw? header (4 bytes)
	req[4] = magicDrw
	req[5] = channel
	binary.BigEndian.PutUint16(req[6:], seq)

	// 3. payload size (4 bytes)
	binary.BigEndian.PutUint32(req[8:], uint32(4+size))

	// 4. payload command (4 bytes)
	binary.BigEndian.PutUint32(req[12:], cmd)

	// 5. payload
	copy(req[16:], payload)

	return req
}

// Keep camera bursts in the kernel while the Go worker is briefly descheduled.
// The host may cap this request; report the effective size rather than changing
// global sysctls or claiming the requested memory was granted.
const requestedUDPReceiveBuffer = 2 * 1024 * 1024

func newUDPConn(host string, port int) (net.Conn, error) {
	return newUDPConnFrom(host, port, nil)
}

func newUDPConnFrom(host string, port int, sourceIP net.IP) (net.Conn, error) {
	// We using raw net.UDPConn, because RemoteAddr should be changed during handshake.
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: sourceIP})
	if err != nil {
		return nil, err
	}

	if err = conn.SetReadBuffer(requestedUDPReceiveBuffer); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("cs2: set UDP receive buffer: %w", err)
	}
	receiveBuffer, err := udpReceiveBufferSize(conn)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("cs2: inspect UDP receive buffer: %w", err)
	}
	fmt.Printf("cs2: UDP receive buffer requested_bytes=%d effective_bytes=%d\n", requestedUDPReceiveBuffer, receiveBuffer)

	addr, err := net.ResolveUDPAddr("udp", host)
	if err != nil {
		addr = &net.UDPAddr{IP: net.ParseIP(host), Port: port}
	}

	return &udpConn{UDPConn: conn, addr: addr, receiveBufferBytes: receiveBuffer}, nil
}

type udpConn struct {
	*net.UDPConn
	addr               *net.UDPAddr
	route              string
	receiveBufferBytes int
}

func (c *udpConn) Read(b []byte) (n int, err error) {
	var addr *net.UDPAddr
	for {
		n, addr, err = c.UDPConn.ReadFromUDP(b)
		if err != nil {
			return 0, err
		}

		if addr.IP.Equal(c.addr.IP) && addr.Port == c.addr.Port {
			//log.Printf("<- %x", b[:n])
			return
		}
	}
}

func (c *udpConn) Write(b []byte) (n int, err error) {
	//log.Printf("-> %x", b)
	return c.UDPConn.WriteToUDP(b, c.addr)
}

func (c *udpConn) RemoteAddr() net.Addr {
	return c.addr
}

func (c *udpConn) WriteUntil(req []byte, ok func(res []byte) bool) ([]byte, error) {
	return c.WriteUntilInterval(req, time.Second, ok)
}

func (c *udpConn) WriteUntilInterval(req []byte, retryInterval time.Duration, ok func(res []byte) bool) ([]byte, error) {
	if retryInterval <= 0 {
		retryInterval = time.Second
	}
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	target := &net.UDPAddr{IP: bytes.Clone(c.addr.IP), Port: c.addr.Port, Zone: c.addr.Zone}
	go func() {
		defer wg.Done()
		timer := time.NewTimer(0)
		defer timer.Stop()
		for {
			select {
			case <-done:
				return
			case <-timer.C:
				if _, err := c.UDPConn.WriteToUDP(req, target); err != nil {
					return
				}
				timer.Reset(retryInterval)
			}
		}
	}()
	defer func() { close(done); wg.Wait() }()
	buf := make([]byte, 1200)
	for {
		n, addr, err := c.UDPConn.ReadFromUDP(buf)
		if err != nil {
			return nil, err
		}
		if !addr.IP.Equal(target.IP) || n < 4 {
			continue
		}
		if ok(buf[:n]) {
			c.addr = addr
			return buf[:n], nil
		}
	}
}

func newTCPConn(addr string) (net.Conn, error) {
	return newTCPConnUntil(addr, time.Now().Add(3*time.Second))
}
func newTCPConnUntil(addr string, deadline time.Time) (net.Conn, error) {
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return nil, context.DeadlineExceeded
	}
	conn, err := net.DialTimeout("tcp", addr, min(remaining, 3*time.Second))
	if err != nil {
		return nil, err
	}
	return &tcpConn{conn.(*net.TCPConn), bufio.NewReader(conn)}, nil
}

type tcpConn struct {
	*net.TCPConn
	rd *bufio.Reader
}

func (c *tcpConn) Read(p []byte) (n int, err error) {
	tmp := make([]byte, 8)
	if _, err = io.ReadFull(c.rd, tmp); err != nil {
		return
	}
	n = int(binary.BigEndian.Uint16(tmp))
	if len(p) < n {
		return 0, fmt.Errorf("tcp: buffer too small")
	}
	_, err = io.ReadFull(c.rd, p[:n])
	//log.Printf("<- %x%x", tmp, p[:n])
	return
}

func (c *tcpConn) Write(req []byte) (n int, err error) {
	n = len(req)
	buf := make([]byte, 8+n)
	binary.BigEndian.PutUint16(buf, uint16(n))
	buf[2] = magicTCP
	copy(buf[8:], req)
	//log.Printf("-> %x", buf)
	_, err = c.TCPConn.Write(buf)
	return
}

var (
	ErrReorderTimeout  = errors.New("cs2: live missing sequence exceeded age budget; reconnect required")
	ErrChannelOverflow = errors.New("cs2: reliable channel buffer full")
	ErrFrameSize       = errors.New("cs2: invalid frame length")
	ErrRDTUsed         = errors.New("cs2: RDT channel already used by this session")
)

const (
	maxFrameSize    = 4 * 1024 * 1024
	maxQueuedBytes  = 16 * 1024 * 1024
	maxReorderBytes = 300 * 1024
)

func newDataChannel(pushSize, popSize int) *dataChannel {
	c := &dataChannel{pushSize: pushSize, pushBuf: make(map[uint16][]byte), popBuf: make(chan []byte, popSize)}
	return c
}

type dataChannel struct {
	mu                                                  sync.Mutex
	waitSeq                                             uint16
	pushBuf                                             map[uint16][]byte
	pushSize                                            int
	reorderBytes                                        int
	gapSince                                            time.Time
	gapTimeout                                          time.Duration
	live                                                bool
	statInOrder, statDup, statAhead, statFull, statAcks int64
	statMaxGap                                          int
	waitData                                            []byte
	waitSize                                            int
	popBuf                                              chan []byte
	queuedBytes                                         int
	dropped                                             int64
	frames                                              int64
	lastPayload                                         time.Time
	closed                                              bool
	err                                                 error
}

func (c *dataChannel) Push(b []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.push(b)
}

func (c *dataChannel) push(b []byte) error {
	if c.closed {
		return nil
	} // cancellation tombstone: never retain late data
	c.lastPayload = time.Now()
	// A transport datagram is bounded before Push; framing never accumulates
	// beyond one maximum frame plus that datagram.
	if len(c.waitData)+len(b) > maxFrameSize+1200 {
		return ErrFrameSize
	}
	c.waitData = append(c.waitData, b...)
	for {
		if c.waitSize == 0 {
			if len(c.waitData) < 4 {
				break
			}
			n := binary.BigEndian.Uint32(c.waitData)
			if n == 0 || n > maxFrameSize {
				return ErrFrameSize
			}
			if c.live && n < hdrSize {
				return ErrFrameSize
			}
			c.waitSize = int(n)
			c.waitData = c.waitData[4:]
		}
		if len(c.waitData) < c.waitSize {
			break
		}
		frame := bytes.Clone(c.waitData[:c.waitSize])
		admitted := false
		if c.queuedBytes+len(frame) <= maxQueuedBytes {
			select {
			case c.popBuf <- frame:
				c.queuedBytes += len(frame)
				admitted = true
			default:
			}
		}
		if !admitted {
			if !c.live {
				return ErrChannelOverflow
			}
			c.dropped++ // only complete media frames can be discarded
		} else {
			c.frames++
		}
		c.waitData = c.waitData[c.waitSize:]
		c.waitSize = 0
	}
	// Avoid retaining a whole consumed backing allocation between frames.
	if len(c.waitData) == 0 {
		c.waitData = nil
	}
	return nil
}

func (c *dataChannel) Pop() ([]byte, bool) {
	data, ok := <-c.popBuf
	if ok {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.closed {
			return nil, false
		}
		c.queuedBytes -= len(data)
	}
	return data, ok
}

func (c *dataChannel) popContext(ctx context.Context, done <-chan struct{}) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-done:
		return nil, net.ErrClosed
	case data, ok := <-c.popBuf:
		if !ok {
			c.mu.Lock()
			err := c.err
			c.mu.Unlock()
			if err == nil {
				err = io.EOF
			}
			return nil, err
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.closed {
			return nil, c.err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		c.queuedBytes -= len(data)
		return data, nil
	}
}

func (c *dataChannel) Close() { c.finish(io.EOF) }
func (c *dataChannel) finish(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	c.closed = true
	c.err = err
	c.waitData = nil
	c.waitSize = 0
	clear(c.pushBuf)
	c.reorderBytes = 0
	c.gapSince = time.Time{}
	// Reliable readers must observe a failure before any previously queued
	// partial transaction can be mistaken for a complete successful result.
	for {
		select {
		case <-c.popBuf:
		default:
			c.queuedBytes = 0
			close(c.popBuf)
			return
		}
	}
}

func (c *dataChannel) recordACK() { c.mu.Lock(); c.statAcks++; c.mu.Unlock() }
func (c *dataChannel) checkGap(now time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.live && !c.closed && !c.gapSince.IsZero() && now.Sub(c.gapSince) >= c.gapTimeout {
		return fmt.Errorf("%w (expected=%d buffered=%d reorder_bytes=%d age_ms=%d)",
			ErrReorderTimeout, c.waitSeq, len(c.pushBuf), c.reorderBytes, now.Sub(c.gapSince).Milliseconds())
	}
	return nil
}

// PushSeq acknowledges retained packets and late duplicates. A full queue is
// unacknowledged so the peer may retransmit. Live age expiry fails the entire
// stream rather than skipping bytes or guessing where a keyframe begins.
func (c *dataChannel) PushSeq(seq uint16, data []byte) (int, error) {
	return c.pushSeqAt(seq, data, time.Now())
}

func (c *dataChannel) pushSeqAt(seq uint16, data []byte, now time.Time) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, nil
	}
	if len(data) > 1192 {
		return -1, ErrFrameSize
	}
	diff := int16(seq - c.waitSeq)
	if diff > 0 {
		if int(diff) > c.statMaxGap {
			c.statMaxGap = int(diff)
		}
		if c.gapSince.IsZero() {
			c.gapSince = now
		}
		if _, ok := c.pushBuf[seq]; ok {
			c.statDup++
			return 0, nil
		}
		if len(c.pushBuf) >= c.pushSize || c.reorderBytes+len(data) > maxReorderBytes {
			c.statFull++
			return -1, nil
		}
		c.pushBuf[seq] = bytes.Clone(data)
		c.reorderBytes += len(data)
		c.statAhead++
		return 0, nil
	}
	if diff < 0 {
		c.statDup++
		return 0, nil
	}
	c.statInOrder++
	for i := 1; ; i++ {
		if err := c.push(data); err != nil {
			return i, err
		}
		c.waitSeq++
		var ok bool
		data, ok = c.pushBuf[c.waitSeq]
		if !ok {
			if len(c.pushBuf) == 0 {
				c.gapSince = time.Time{}
			} else {
				// Ordered bytes advanced past the previous missing sequence.
				// The next hole has its own age. Keeping the old timestamp
				// would disconnect a continuously progressing reordered stream.
				c.gapSince = now
			}
			return i, nil
		}
		delete(c.pushBuf, c.waitSeq)
		c.reorderBytes -= len(data)
	}
}

// ChannelStats describes transport progress, not advancing video PTS or display
// health. Ages are -1 until that observation exists.
type ChannelStats struct {
	InOrder             int64  `json:"in_order"`
	Duplicates          int64  `json:"duplicates"`
	Ahead               int64  `json:"ahead"`
	Full                int64  `json:"full"`
	ACKs                int64  `json:"acks"`
	MaxGap              int    `json:"max_gap"`
	Buffered            int    `json:"buffered"`
	ReorderBytes        int    `json:"reorder_bytes"`
	PendingFrameBytes   int    `json:"pending_frame_bytes"`
	QueuedBytes         int    `json:"queued_bytes"`
	CompleteFrames      int64  `json:"complete_frames"`
	DroppedMediaFrames  int64  `json:"dropped_media_frames"`
	GapAgeMS            int64  `json:"gap_age_ms"`
	OrderedPayloadAgeMS int64  `json:"ordered_payload_age_ms"`
	Closed              bool   `json:"closed"`
	Error               string `json:"error,omitempty"`
}

type TransportStats struct {
	LocalAddr          string           `json:"local_addr"`
	ReceiveBufferBytes int              `json:"receive_buffer_bytes"`
	LastError          string           `json:"last_error,omitempty"`
	Peer               string           `json:"peer"`
	Route              string           `json:"route"`
	ACKIntervalMS      int64            `json:"ack_interval_ms"`
	ACKDatagrams       int64            `json:"ack_datagrams"`
	ACKEntries         int64            `json:"ack_entries"`
	ACKPending         int              `json:"ack_pending"`
	ACKMaxDelayMS      int64            `json:"ack_max_delay_ms"`
	Channels           [4]*ChannelStats `json:"channels"`
}

func (c *Conn) useImmediateLANACK() bool {
	return c.isLANPeer() && !c.options.ACKIntervalExplicit
}

func (c *Conn) isLANPeer() bool {
	u, ok := c.Conn.(*udpConn)
	if !ok {
		return false
	}
	if u.route == "lan" {
		return true
	}
	return u.route == "" && u.addr != nil && directRoute(u.addr.IP) == "lan"
}

func directRoute(ip net.IP) string {
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return "lan"
	}
	return "public_direct"
}

func ageMS(now, at time.Time) int64 {
	if at.IsZero() {
		return -1
	}
	return now.Sub(at).Milliseconds()
}
func (c *Conn) TransportStats() TransportStats {
	c.initialize()
	ackMS := c.options.ACKInterval.Milliseconds()
	if c.useImmediateLANACK() {
		ackMS = 0
	}
	s := TransportStats{Peer: c.Conn.RemoteAddr().String(), Route: "unknown", ACKIntervalMS: ackMS}
	if local := c.Conn.LocalAddr(); local != nil {
		s.LocalAddr = local.String()
	}
	c.errMu.Lock()
	if c.err != nil {
		s.LastError = c.err.Error()
	}
	c.errMu.Unlock()
	if u, ok := c.Conn.(*udpConn); ok {
		s.ReceiveBufferBytes = u.receiveBufferBytes
		s.Route = u.route
		if s.Route == "" {
			s.Route = directRoute(u.addr.IP)
		}
	}
	c.statsMu.Lock()
	a := c.mediaAcks
	c.statsMu.Unlock()
	if a != nil {
		a.mu.Lock()
		s.ACKDatagrams = a.datagrams
		s.ACKEntries = a.entries
		s.ACKPending = len(a.seqs)
		s.ACKMaxDelayMS = a.maxDelay.Milliseconds()
		a.mu.Unlock()
	}
	now := time.Now()
	c.channelsMu.RLock()
	defer c.channelsMu.RUnlock()
	for ch, v := range c.channels {
		if v == nil {
			continue
		}
		v.mu.Lock()
		var channelError string
		if v.err != nil {
			channelError = v.err.Error()
		}
		s.Channels[ch] = &ChannelStats{
			InOrder: v.statInOrder, Duplicates: v.statDup, Ahead: v.statAhead, Full: v.statFull, ACKs: v.statAcks, MaxGap: v.statMaxGap, Buffered: len(v.pushBuf), ReorderBytes: v.reorderBytes, PendingFrameBytes: len(v.waitData), QueuedBytes: v.queuedBytes, CompleteFrames: v.frames, DroppedMediaFrames: v.dropped, GapAgeMS: ageMS(now, v.gapSince), OrderedPayloadAgeMS: ageMS(now, v.lastPayload), Closed: v.closed, Error: channelError,
		}
		v.mu.Unlock()
	}
	return s
}

// RDTChannel is an opt-in CH1 byte-frame transport. It does not discover
// cameras, send commands or assert model capabilities. Higher layers must
// verify the model's framing, correlate responses and validate end markers.
// One owner per CS2 session prevents canceled replies entering a new request.
// ReadFrame has a 10s idle bound; WriteFrame has a 30s total bound. Caller
// deadlines may be earlier. Canceling either operation retires CH1 permanently.
type RDTChannel struct {
	conn      *Conn
	channel   *dataChannel
	ctx       context.Context
	cancel    context.CancelFunc
	writeGate chan struct{}
	seq       uint16
}

func (c *Conn) OpenRDT(ctx context.Context, ch byte) (*RDTChannel, error) {
	c.initialize()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if ch != 1 {
		return nil, errors.New("cs2: only RDT channel 1 is supported")
	}
	c.rdtMu.Lock()
	defer c.rdtMu.Unlock()
	if c.rdt != nil {
		return nil, ErrRDTUsed
	}
	select {
	case <-c.done:
		return nil, c.Error()
	default:
	}
	rctx, cancel := context.WithCancel(ctx)
	// 250-datagram reorder holes on fast LAN peers with ~1 KiB SDK chunks can
	// burst more than 256 frames before the reader re-acquires the channel lock;
	// 512 absorbs that burst while maxQueuedBytes (16 MiB) still bounds memory.
	r := &RDTChannel{conn: c, channel: newDataChannel(250, 512), ctx: rctx, cancel: cancel, writeGate: make(chan struct{}, 1)}
	c.channelsMu.Lock()
	c.channels[1] = r.channel
	c.channelsMu.Unlock()
	c.rdt = r
	go func() {
		select {
		case <-rctx.Done():
			r.channel.finish(rctx.Err())
		case <-c.done:
			r.channel.finish(c.Error())
		}
	}()
	return r, nil
}

func (r *RDTChannel) Close() error {
	r.cancel()
	r.channel.finish(context.Canceled)
	// A canceled socket write is interrupted through its operation context;
	// wait for that writer to leave before handing ownership back to callers.
	r.writeGate <- struct{}{}
	<-r.writeGate
	return nil
}
func (r *RDTChannel) ReadFrame(ctx context.Context) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := r.terminalError(); err != nil {
		return nil, err
	}
	data, err := r.channel.popContext(ctx, r.ctx.Done())
	if err != nil && ctx.Err() != nil {
		r.channel.finish(ctx.Err())
		r.Close()
		return nil, ctx.Err()
	}
	if terminal := r.terminalError(); terminal != nil {
		return nil, terminal
	}
	return data, err
}

func (r *RDTChannel) terminalError() error {
	r.channel.mu.Lock()
	err := r.channel.err
	r.channel.mu.Unlock()
	if err != nil {
		return err
	}
	return r.ctx.Err()
}

func (r *RDTChannel) WriteFrame(ctx context.Context, frame []byte) (err error) {
	op, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	stop := context.AfterFunc(r.ctx, cancel)
	defer stop()
	ctx = op
	if len(frame) == 0 || len(frame) > maxFrameSize {
		return ErrFrameSize
	}
	if err = r.terminalError(); err != nil {
		return err
	}
	select {
	case r.writeGate <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	case <-r.ctx.Done():
		return r.ctx.Err()
	case <-r.conn.done:
		return r.conn.Error()
	}
	defer func() {
		if err != nil {
			r.channel.finish(err)
			r.cancel()
		}
		<-r.writeGate
	}()
	// Do not reuse this channel after an interrupted multi-datagram write.
	data := binary.BigEndian.AppendUint32(nil, uint32(len(frame)))
	data = append(data, frame...)
	for len(data) > 0 {
		if err = ctx.Err(); err != nil {
			return err
		}
		n := min(len(data), 1192)
		seq := r.seq
		r.seq++
		req := make([]byte, 8+n)
		req[0], req[1], req[4], req[5] = magic, msgDrw, magicDrw, 1
		binary.BigEndian.PutUint16(req[2:4], uint16(n+4))
		binary.BigEndian.PutUint16(req[6:8], seq)
		copy(req[8:], data[:n])
		if err = r.writeChunk(ctx, seq, req); err != nil {
			return err
		}
		data = data[n:]
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return r.terminalError()
}

func (r *RDTChannel) writeChunk(ctx context.Context, seq uint16, req []byte) error {
	if r.conn.isTCP {
		_, err := r.conn.write(ctx, req)
		return err
	}
	ack := &commandAck{seq: seq, done: make(chan struct{})}
	r.conn.rdtAck.Store(ack)
	defer r.conn.rdtAck.CompareAndSwap(ack, nil)
	for attempt := 0; attempt < 5; attempt++ {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-r.ctx.Done():
			return r.ctx.Err()
		case <-r.conn.done:
			return r.conn.Error()
		default:
		}
		if _, err := r.conn.write(ctx, req); err != nil {
			return err
		}
		timer := time.NewTimer(time.Second)
		select {
		case <-ack.done:
			timer.Stop()
			return nil
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-r.ctx.Done():
			timer.Stop()
			return r.ctx.Err()
		case <-r.conn.done:
			timer.Stop()
			return r.conn.Error()
		case <-timer.C:
		}
	}
	return errors.New("cs2: RDT chunk acknowledgement timed out")
}

func (c *Conn) acknowledgeRDT(b []byte) {
	acknowledgeChannel(b, 1, c.rdtAck.Load())
}

func acknowledgeChannel(b []byte, ch byte, ack *commandAck) {
	if ack == nil || len(b) < 10 || b[0] != magic || b[1] != msgDrwAck || b[4] != magicDrw || b[5] != ch || int(binary.BigEndian.Uint16(b[2:4])) != len(b)-4 {
		return
	}
	count := int(binary.BigEndian.Uint16(b[6:8]))
	if count == 0 || 8+2*count != len(b) {
		return
	}
	for i := 0; i < count; i++ {
		if binary.BigEndian.Uint16(b[8+2*i:]) == ack.seq {
			ack.once.Do(func() { close(ack.done) })
			return
		}
	}
}
