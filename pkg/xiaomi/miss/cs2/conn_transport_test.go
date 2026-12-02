package cs2

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"
)

func framed(payload []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(payload))), payload...)
}
func drw(ch byte, seq uint16, payload []byte) []byte {
	b := make([]byte, 8+len(payload))
	b[0], b[1], b[4], b[5] = magic, msgDrw, magicDrw, ch
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)-4))
	binary.BigEndian.PutUint16(b[6:8], seq)
	copy(b[8:], payload)
	return b
}
func ackFrame(ch byte, seq uint16) []byte {
	return []byte{magic, msgDrwAck, 0, 6, magicDrw, ch, 0, 1, byte(seq >> 8), byte(seq)}
}
func sendPeer(t *testing.T, c *Conn, peer *net.UDPConn, b []byte) {
	t.Helper()
	if _, err := peer.WriteToUDP(b, c.Conn.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
}
func readPeer(t *testing.T, peer *net.UDPConn) []byte {
	t.Helper()
	peer.SetReadDeadline(time.Now().Add(time.Second))
	b := make([]byte, 1600)
	n, _, err := peer.ReadFromUDP(b)
	if err != nil {
		t.Fatal(err)
	}
	return b[:n]
}

func TestReorderWrapDuplicateAndInputOwnership(t *testing.T) {
	c := newDataChannel(4, 4)
	c.waitSeq = 65535
	b := framed([]byte("bounded frame"))
	first, second := b[:6], b[6:]
	if n, err := c.PushSeq(0, second); n != 0 || err != nil {
		t.Fatalf("ahead=%d %v", n, err)
	}
	second[0] ^= 0xff
	if n, err := c.PushSeq(0, second); n != 0 || err != nil {
		t.Fatalf("duplicate=%d %v", n, err)
	}
	if n, err := c.PushSeq(65535, first); n != 2 || err != nil {
		t.Fatalf("wrap drain=%d %v", n, err)
	}
	got, ok := c.Pop()
	if !ok || string(got) != "bounded frame" {
		t.Fatalf("frame=%q/%v", got, ok)
	}
	if c.waitSeq != 1 || len(c.pushBuf) != 0 || c.reorderBytes != 0 {
		t.Fatalf("wrap state: seq=%d buffered=%d bytes=%d", c.waitSeq, len(c.pushBuf), c.reorderBytes)
	}
	if n, err := c.PushSeq(65535, first); n != 0 || err != nil {
		t.Fatalf("late duplicate=%d %v", n, err)
	}
	if c.statDup != 2 {
		t.Fatalf("duplicate counter=%d", c.statDup)
	}
}

func TestRDTRecoveredSDKFileBurstFitsBeforeReaderCanDrain(t *testing.T) {
	local, peer := net.Pipe()
	defer local.Close()
	defer peer.Close()
	c := &Conn{Conn: local}
	r, err := c.OpenRDT(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer c.stop()
	defer r.Close()
	var wire []byte
	for i := 0; i < 120; i++ {
		wire = append(wire, framed(bytes.Repeat([]byte{byte(i)}, 2048))...)
	}
	var datagrams [][]byte
	for len(wire) > 0 {
		n := min(1024, len(wire))
		datagrams = append(datagrams, wire[:n])
		wire = wire[n:]
	}
	if len(datagrams) >= 250 {
		t.Fatal("fixture exceeds measured reorder window")
	}
	for seq := 1; seq < len(datagrams); seq++ {
		if _, err = r.channel.PushSeq(uint16(seq), datagrams[seq]); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = r.channel.PushSeq(0, datagrams[0]); err != nil {
		t.Fatalf("recovered file burst overflowed before reader could run: %v", err)
	}
	for i := 0; i < 120; i++ {
		frame, readErr := r.ReadFrame(context.Background())
		if readErr != nil || !bytes.Equal(frame, bytes.Repeat([]byte{byte(i)}, 2048)) {
			t.Fatalf("file frame %d was lost or altered: %v", i, readErr)
		}
	}
	if r.channel.queuedBytes != 0 || r.channel.reorderBytes != 0 || len(r.channel.pushBuf) != 0 {
		t.Fatal("completed transfer retained queued bytes")
	}
}

func TestLiveGapAgeAndFullQueueNeverSkipBytes(t *testing.T) {
	c := newDataChannel(1, 4)
	c.live = true
	c.gapTimeout = 500 * time.Millisecond
	at := time.Unix(100, 0)
	if n, err := c.pushSeqAt(1, []byte{1, 2, 3}, at); n != 0 || err != nil {
		t.Fatalf("ahead=%d %v", n, err)
	}
	if n, err := c.pushSeqAt(2, []byte{4}, at.Add(time.Millisecond)); n != -1 || err != nil {
		t.Fatalf("full=%d %v", n, err)
	}
	if err := c.checkGap(at.Add(499 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if err := c.checkGap(at.Add(500 * time.Millisecond)); !errors.Is(err, ErrReorderTimeout) {
		t.Fatalf("expiry=%v", err)
	}
	if c.waitSeq != 0 || len(c.waitData) != 0 || len(c.popBuf) != 0 {
		t.Fatal("missing bytes were skipped into output")
	}
	c.finish(ErrReorderTimeout)
	if n, err := c.PushSeq(0, []byte{9}); n != 0 || err != nil {
		t.Fatalf("late canceled=%d %v", n, err)
	}
	if len(c.pushBuf) != 0 || c.waitData != nil {
		t.Fatal("cancellation retained bytes")
	}
}

func TestRecoveredGapClearsAgeAndReliableChannelHasNoSkipPolicy(t *testing.T) {
	c := newDataChannel(2, 2)
	c.live = true
	c.gapTimeout = 500 * time.Millisecond
	at := time.Now()
	b := framed(make([]byte, hdrSize))
	c.pushSeqAt(1, b[10:], at)
	if _, err := c.pushSeqAt(0, b[:10], at.Add(time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if err := c.checkGap(at.Add(time.Hour)); err != nil {
		t.Fatalf("recovered gap expired: %v", err)
	}
	reliable := newDataChannel(2, 2)
	reliable.gapTimeout = time.Millisecond
	reliable.pushSeqAt(1, []byte{0}, at)
	if err := reliable.checkGap(at.Add(time.Hour)); err != nil {
		t.Fatalf("control bytes used media policy: %v", err)
	}
	if reliable.waitSeq != 0 {
		t.Fatal("reliable sequence skipped")
	}
}

func TestRecoveringOneHoleStartsAgeForTheNextMissingSequence(t *testing.T) {
	c := newDataChannel(8, 4)
	c.live = true
	c.gapTimeout = 500 * time.Millisecond
	at := time.Unix(100, 0)
	b := framed(make([]byte, hdrSize))
	// Sequence 1 and 3 arrive before 0; 2 is a separate, later hole.
	c.pushSeqAt(1, b[8:16], at)
	c.pushSeqAt(3, b[24:], at.Add(300*time.Millisecond))
	if _, err := c.pushSeqAt(0, b[:8], at.Add(400*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if c.waitSeq != 2 {
		t.Fatalf("previous hole did not recover: %d", c.waitSeq)
	}
	if err := c.checkGap(at.Add(600 * time.Millisecond)); err != nil {
		t.Fatalf("new hole inherited an already recovered hole's age: %v", err)
	}
	if _, err := c.pushSeqAt(2, b[16:24], at.Add(700*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	got, ok := c.Pop()
	if !ok || !bytes.Equal(got, b[4:]) {
		t.Fatal("reordered frame was not retained intact")
	}
	if err := c.checkGap(at.Add(time.Hour)); err != nil {
		t.Fatal("completed frame retained a gap", err)
	}
}

func TestStrictFramingAndReliableQueueOverflow(t *testing.T) {
	for _, size := range []uint32{0, maxFrameSize + 1, 0xffffffff} {
		c := newDataChannel(1, 1)
		if err := c.Push(binary.BigEndian.AppendUint32(nil, size)); !errors.Is(err, ErrFrameSize) {
			t.Fatalf("length=%d err=%v", size, err)
		}
	}
	c := newDataChannel(2, 1)
	b := framed([]byte("one"))
	if err := c.Push(b[:4]); err != nil {
		t.Fatal(err)
	}
	if c.waitSize != 3 {
		t.Fatal("four-byte size prefix did not parse")
	}
	if err := c.Push(b[4:]); err != nil {
		t.Fatal(err)
	}
	if err := c.Push(framed([]byte("two"))); !errors.Is(err, ErrChannelOverflow) {
		t.Fatalf("overflow=%v", err)
	}
	if c.dropped != 0 {
		t.Fatal("reliable overflow silently dropped a frame")
	}
	live := newDataChannel(1, 1)
	live.live = true
	b = framed(make([]byte, hdrSize))
	if err := live.Push(append(bytes.Clone(b), b...)); err != nil {
		t.Fatal(err)
	}
	if live.dropped != 1 || live.frames != 1 || live.waitSize != 0 || len(live.waitData) != 0 {
		t.Fatal("media dropped partial frame")
	}
}

func TestWorkerLiveGapExpiresWithoutFurtherTraffic(t *testing.T) {
	c, peer := closeTestPair(t)
	c.options.GapTimeout = 100 * time.Millisecond
	go c.worker()
	sendPeer(t, c, peer, drw(2, 1, []byte{1}))
	result := make(chan error, 1)
	go func() { _, _, err := c.ReadPacket(); result <- err }()
	select {
	case err := <-result:
		if !errors.Is(err, ErrReorderTimeout) {
			t.Fatalf("gap error=%v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("idle missing sequence wedged media reader")
	}
	// Retiring an unrecoverable session tells the camera before closing UDP.
	// Otherwise the next login can collide with the camera's ghost peer.
	notified := false
	for i := 0; i < 2; i++ {
		b := readPeer(t, peer)
		if len(b) >= 4 && b[1] == msgClose {
			notified = true
			break
		}
	}
	if !notified {
		t.Fatal("media gap closed locally without releasing the remote session")
	}
}

func TestRDTFramesReorderAndCancellationIsolation(t *testing.T) {
	c, peer := closeTestPair(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r, err := c.OpenRDT(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	go c.worker()
	frame := framed([]byte("history bytes"))
	sendPeer(t, c, peer, drw(1, 1, frame[7:]))
	readPeer(t, peer)
	sendPeer(t, c, peer, drw(1, 0, frame[:7]))
	readPeer(t, peer)
	got, err := r.ReadFrame(context.Background())
	if err != nil || string(got) != "history bytes" {
		t.Fatalf("frame=%q %v", got, err)
	}
	cancel()
	if _, err = r.ReadFrame(context.Background()); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel=%v", err)
	}
	if _, err = c.OpenRDT(context.Background(), 1); !errors.Is(err, ErrRDTUsed) {
		t.Fatalf("reopen=%v", err)
	}
	sendPeer(t, c, peer, drw(1, 2, framed([]byte("late history"))))
	if b := readPeer(t, peer); b[1] != msgDrwAck || b[5] != 1 {
		t.Fatalf("late ACK=%x", b)
	}
	sendPeer(t, c, peer, drw(0, 0, framed([]byte{0x01, 0x01, 0, 0})))
	readPeer(t, peer)
	cmd, _, err := c.ReadCommand()
	if err != nil || cmd != 0x101 {
		t.Fatalf("live control disrupted by cancel: %x %v", cmd, err)
	}
	// Canceling History must also preserve the actual CH2 live data path.
	live := append(make([]byte, hdrSize), []byte("live video continues")...)
	sendPeer(t, c, peer, drw(2, 0, framed(live)))
	if b := readPeer(t, peer); b[1] != msgDrwAck || b[5] != 2 {
		t.Fatalf("CH2 ACK=%x", b)
	}
	_, media, err := c.ReadPacket()
	if err != nil || string(media) != "live video continues" {
		t.Fatalf("CH2 after cancel=%q %v", media, err)
	}
	s := c.TransportStats()
	if !s.Channels[1].Closed || s.Channels[1].QueuedBytes != 0 || s.Channels[1].PendingFrameBytes != 0 {
		t.Fatalf("canceled channel retained state: %+v", s.Channels[1])
	}
}

func TestRDTWriteUsesChannelSequenceAndRejectsUnrelatedACK(t *testing.T) {
	c, peer := closeTestPair(t)
	r, err := c.OpenRDT(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	go c.worker()
	result := make(chan error, 1)
	payload := bytes.Repeat([]byte{0x5a}, 1400)
	go func() { result <- r.WriteFrame(context.Background(), payload) }()
	first := readPeer(t, peer)
	if first[5] != 1 || binary.BigEndian.Uint16(first[6:8]) != 0 || len(first) != 1200 {
		t.Fatalf("first chunk size/channel=%d/%d", len(first), first[5])
	}
	for _, bad := range [][]byte{ackFrame(0, 0), ackFrame(2, 0), ackFrame(1, 1), {magic, msgDrwAck, 0, 6, magicDrw, 1, 0, 2, 0, 0}} {
		sendPeer(t, c, peer, bad)
	}
	select {
	case err := <-result:
		t.Fatalf("unrelated ACK completed transfer: %v", err)
	case <-time.After(25 * time.Millisecond):
	}
	sendPeer(t, c, peer, ackFrame(1, 0))
	second := readPeer(t, peer)
	if second[5] != 1 || binary.BigEndian.Uint16(second[6:8]) != 1 {
		t.Fatal("wrong next channel/sequence")
	}
	joined := append(bytes.Clone(first[8:]), second[8:]...)
	if !bytes.Equal(joined, framed(payload)) {
		t.Fatal("wire framing changed payload")
	}
	sendPeer(t, c, peer, ackFrame(1, 1))
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("RDT write did not finish")
	}
	if c.rdtAck.Load() != nil {
		t.Fatal("completed RDT retained ACK callback")
	}
}

func TestRDTWriteCancellationReleasesWaitersAndInvalidLengthDoesNotSend(t *testing.T) {
	c, peer := closeTestPair(t)
	r, err := c.OpenRDT(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	go c.worker()
	if err := r.WriteFrame(context.Background(), make([]byte, maxFrameSize+1)); !errors.Is(err, ErrFrameSize) {
		t.Fatalf("unbounded send=%v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- r.WriteFrame(ctx, []byte("unacknowledged")) }()
	readPeer(t, peer)
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancel=%v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("canceled write retained wait")
	}
	if c.rdtAck.Load() != nil {
		t.Fatal("canceled RDT retained ACK callback")
	}
}

func TestRDTMalformedFrameFailsOnlyHistoryChannel(t *testing.T) {
	c, peer := closeTestPair(t)
	r, err := c.OpenRDT(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	go c.worker()
	sendPeer(t, c, peer, drw(1, 0, []byte{0xff, 0xff, 0xff, 0xff}))
	readPeer(t, peer)
	if _, err := r.ReadFrame(context.Background()); !errors.Is(err, ErrFrameSize) {
		t.Fatalf("invalid frame=%v", err)
	}
	sendPeer(t, c, peer, drw(0, 0, framed([]byte{1, 1, 0, 0})))
	readPeer(t, peer)
	if _, _, err := c.ReadCommand(); err != nil {
		t.Fatalf("history failure killed control: %v", err)
	}
}

func TestUDPRejectsDifferentResponderPortAfterHandshake(t *testing.T) {
	c, peer := closeTestPair(t)
	outsider, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer outsider.Close()
	go c.worker()
	sendPeer(t, c, outsider, drw(0, 0, framed([]byte{2, 2, 0, 0})))
	sendPeer(t, c, peer, drw(0, 0, framed([]byte{1, 1, 0, 0})))
	readPeer(t, peer)
	cmd, _, err := c.ReadCommand()
	if err != nil || cmd != 0x101 {
		t.Fatalf("foreign peer injected command: %x %v", cmd, err)
	}
}

func TestACKProfilesSyntheticHeaderReplay(t *testing.T) {
	// Synthetic sanitized headers include bursts, sparse traffic, duplicates,
	// out-of-order delivery and uint16 wrap. This is not a camera benchmark.
	arrivals := []int{0, 1, 2, 2, 3, 4, 4, 5, 6, 7, 8, 9, 9, 10, 11, 12, 13, 13, 14, 29, 31, 32, 33, 70}
	seqs := []uint16{65530, 65531, 65532, 65531, 65534, 65533, 65535, 0, 1, 2, 3, 4, 5, 5, 6, 7, 9, 8, 10, 11, 12, 13, 12, 14}
	for _, route := range []string{"lan", "relay"} {
		for _, ms := range []int{5, 10, 20} {
			t.Run(fmt.Sprintf("%s/%dms", route, ms), func(t *testing.T) {
				var wire bytes.Buffer
				a := &mediaAckBatch{writer: &wire}
				at := time.Unix(100, 0)
				next := 0
				for now := 0; now <= 100; now++ {
					for next < len(arrivals) && arrivals[next] == now {
						if err := a.addAt(seqs[next], at.Add(time.Duration(now)*time.Millisecond)); err != nil {
							t.Fatal(err)
						}
						next++
					}
					if now > 0 && now%ms == 0 {
						if err := a.flushAtTime(at.Add(time.Duration(now) * time.Millisecond)); err != nil {
							t.Fatal(err)
						}
					}
				}
				if a.maxDelay > time.Duration(ms)*time.Millisecond {
					t.Fatalf("profile exceeded flush bound: %v", a.maxDelay)
				}
				var got []uint16
				b := wire.Bytes()
				datagrams := 0
				for len(b) > 0 {
					n := int(binary.BigEndian.Uint16(b[2:4])) + 4
					count := int(binary.BigEndian.Uint16(b[6:8]))
					if count > 17 {
						t.Fatal("batch exceeded17")
					}
					for i := 0; i < count; i++ {
						got = append(got, binary.BigEndian.Uint16(b[8+2*i:]))
					}
					b = b[n:]
					datagrams++
				}
				if fmt.Sprint(got) != fmt.Sprint(seqs) {
					t.Fatal("ACK sequence ordering/duplicates changed")
				}
				t.Logf("synthetic %s ACK profile=%dms entries=%d datagrams=%d bytes=%d max_delay=%v", route, ms, len(got), datagrams, wire.Len(), a.maxDelay)
			})
		}
	}
}

func TestRDTReadDeadlineRetiresChannelAndIgnoresLateResult(t *testing.T) {
	c, peer := closeTestPair(t)
	r, err := c.OpenRDT(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	go c.worker()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := r.ReadFrame(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("read deadline=%v", err)
	}
	sendPeer(t, c, peer, drw(1, 0, framed([]byte("late"))))
	readPeer(t, peer)
	if err := r.WriteFrame(context.Background(), []byte("next")); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timed-out transaction reused channel=%v", err)
	}
}

func TestRDTCancelInterruptsBlockedSocketWriteAndCloseIsQuiescent(t *testing.T) {
	local, remote := net.Pipe()
	defer remote.Close()
	c := &Conn{Conn: local, isTCP: true, channels: [4]*dataChannel{newDataChannel(32, 10), nil, newDataChannel(250, 1000), nil}}
	defer c.Close()
	r, err := c.OpenRDT(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- r.WriteFrame(ctx, []byte("socket has no reader")) }()
	deadline := time.Now().Add(time.Second)
	for len(c.wireGate) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(c.wireGate) == 0 {
		t.Fatal("write never entered socket gate")
	}
	cancel()
	closed := make(chan struct{})
	go func() { r.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("Close did not await canceled write")
	}
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("blocked socket cancel=%v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("write outlived Close")
	}
	if len(c.wireGate) != 0 || len(r.writeGate) != 0 {
		t.Fatal("Close returned with owned writer")
	}
	// The canceled CH1 deadline must not poison a following CH0/control write.
	go func() { remote.Read(make([]byte, 100)) }()
	if _, err := c.Write([]byte{magic, msgPing, 0, 0}); err != nil {
		t.Fatalf("canceled CH1 poisoned control deadline: %v", err)
	}
}

func TestWritePacketPreservesPayloadAndBoundsFraming(t *testing.T) {
	c, peer := closeTestPair(t)
	hdr := bytes.Repeat([]byte{0x3a}, hdrSize)
	payload := []byte("audio bytes")
	if err := c.WritePacket(hdr, payload); err != nil {
		t.Fatal(err)
	}
	got := readPeer(t, peer)
	if !bytes.Equal(got[12:44], hdr) || !bytes.Equal(got[44:], payload) {
		t.Fatal("outgoing media header replaced its payload")
	}
	if err := c.WritePacket(hdr, make([]byte, 1157)); !errors.Is(err, ErrFrameSize) {
		t.Fatalf("oversized media=%v", err)
	}
	if err := c.WriteCommand(1, make([]byte, 1185)); !errors.Is(err, ErrFrameSize) {
		t.Fatalf("oversized command=%v", err)
	}
}

func TestSparseACKProfilesFlushAtSelectedDeadline(t *testing.T) {
	for _, ms := range []int{5, 10, 20} {
		var wire bytes.Buffer
		a := &mediaAckBatch{writer: &wire}
		at := time.Unix(100, 0)
		if err := a.addAt(7, at); err != nil {
			t.Fatal(err)
		}
		if wire.Len() != 0 {
			t.Fatal("sparse ACK sent before deadline")
		}
		if err := a.flushAtTime(at.Add(time.Duration(ms) * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if a.maxDelay != time.Duration(ms)*time.Millisecond || a.entries != 1 || a.datagrams != 1 {
			t.Fatalf("sparse %dms delay=%v entries=%d", ms, a.maxDelay, a.entries)
		}
	}
}

func TestTransportOptionsRejectUnboundedProfilesBeforeDial(t *testing.T) {
	for _, o := range []TransportOptions{{ACKInterval: time.Millisecond}, {ACKInterval: 21 * time.Millisecond}, {GapTimeout: 99 * time.Millisecond}, {GapTimeout: 16 * time.Second}} {
		if _, err := DialWithOptions("invalid.example", "udp", o); err == nil {
			t.Fatalf("accepted unbounded profile=%+v", o)
		}
	}
}

func TestDefaultGapBudgetRetainsObservedRecoverableDelivery(t *testing.T) {
	o, err := (TransportOptions{}).normalized()
	if err != nil || o.GapTimeout != 12*time.Second || o.ACKInterval != 5*time.Millisecond {
		t.Fatalf("default transport profile=%+v error=%v", o, err)
	}
	c := newDataChannel(250, 1000)
	c.live, c.gapTimeout = true, o.GapTimeout
	at := time.Unix(100, 0)
	if _, err = c.pushSeqAt(1, []byte{1}, at); err != nil {
		t.Fatal(err)
	}
	// This is the longest missing-sequence recovery in the official Gate
	// capture, not a claim about presentation or a synthetic media frame.
	if err = c.checkGap(at.Add(1404331 * time.Microsecond)); err != nil {
		t.Fatalf("recoverable delivery cut off: %v", err)
	}
	// Tawa's 9.42s stall recovery observed on the official Xiaomi Home app.
	if err = c.checkGap(at.Add(9500 * time.Millisecond)); err != nil {
		t.Fatalf("recoverable delivery cut off: %v", err)
	}
	if err = c.checkGap(at.Add(12 * time.Second)); !errors.Is(err, ErrReorderTimeout) {
		t.Fatalf("unrecoverable gap not bounded: %v", err)
	}
}

func TestLANPeerSendsImmediateChannel2ACK(t *testing.T) {
	server, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	serverAddr := server.LocalAddr().(*net.UDPAddr)
	clientAddr := client.LocalAddr().(*net.UDPAddr)
	c := newConn(&udpConn{UDPConn: client, addr: serverAddr, route: "lan"}, TransportOptions{})
	defer c.Close()
	if !c.isLANPeer() {
		t.Fatal("expected loopback/private peer to be classified as LAN")
	}
	if got := c.TransportStats().ACKIntervalMS; got != 0 {
		t.Fatalf("expected 0ms effective ACK interval on LAN, got %d", got)
	}
	if _, err := server.WriteToUDP(drw(2, 0, framed([]byte("idr"))), clientAddr); err != nil {
		t.Fatal(err)
	}
	_ = server.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 64)
	n, _, err := server.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("expected immediate LAN CH2 ACK: %v", err)
	}
	if !bytes.Equal(buf[:n], ackFrame(2, 0)) {
		t.Fatalf("got %x want %x", buf[:n], ackFrame(2, 0))
	}
}

func TestLocalDiscoveryUsesTheAbsoluteDeadline(t *testing.T) {
	peer, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	start := time.Now()
	c, err := DialUntil(peer.LocalAddr().String(), "udp", TransportOptions{}, start.Add(120*time.Millisecond))
	if c != nil {
		c.Close()
		t.Fatal("unresponsive peer connected")
	}
	var timeout net.Error
	if !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Fatalf("expected bounded discovery timeout, got %v", err)
	}
	if elapsed := time.Since(start); elapsed < 100*time.Millisecond || elapsed > 500*time.Millisecond {
		t.Fatalf("120ms discovery took %s", elapsed)
	}
	if c, err = DialUntil(peer.LocalAddr().String(), "udp", TransportOptions{}, time.Now().Add(-time.Second)); c != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expired discovery: %v %v", c, err)
	}
}
