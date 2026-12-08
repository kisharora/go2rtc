package miss

import (
	"testing"
	"time"

	"github.com/AlexxIT/go2rtc/pkg/core"
	"github.com/pion/rtp"
	"github.com/stretchr/testify/require"
)

func attachTestChild(t *testing.T, recv *core.Receiver) (*core.Sender, chan *core.Packet) {
	t.Helper()
	got := make(chan *core.Packet, 32)
	s := core.NewSender(&core.Media{}, recv.Codec)
	s.Handler = func(pkt *core.Packet) {
		got <- pkt
	}
	s.WithParent(recv)
	s.Start()
	t.Cleanup(s.Close)
	return s, got
}

func TestGOPCacheSuppressesPreIDRPFramesAndStaleReplay(t *testing.T) {
	codec := &core.Codec{Name: core.CodecH264, PayloadType: core.PayloadTypeRAW, ClockRate: 90000}
	recv := core.NewReceiver(&core.Media{}, codec)
	_, ch1 := attachTestChild(t, recv)

	var g gopCache
	pFrame := &core.Packet{Header: rtp.Header{Timestamp: 1000}, Payload: []byte{0, 0, 0, 2, 0x41, 0x01}}
	idrFrame := &core.Packet{Header: rtp.Header{Timestamp: 2000}, Payload: []byte{0, 0, 0, 2, 0x65, 0x01}}
	pFrame2 := &core.Packet{Header: rtp.Header{Timestamp: 3000}, Payload: []byte{0, 0, 0, 2, 0x41, 0x02}}
	pFrame3 := &core.Packet{Header: rtp.Header{Timestamp: 4000}, Payload: []byte{0, 0, 0, 2, 0x41, 0x03}}

	// P-frame before any keyframe must not reach existing subscribers.
	g.write(recv, pFrame, false)
	select {
	case pkt := <-ch1:
		t.Fatalf("unexpected P-frame before keyframe: %+v", pkt)
	case <-time.After(25 * time.Millisecond):
	}

	// IDR anchors gopCache and flows to existing subscriber; P2 follows.
	g.write(recv, idrFrame, true)
	g.write(recv, pFrame2, false)
	require.Equal(t, idrFrame, <-ch1)
	require.Equal(t, pFrame2, <-ch1)

	// New subscriber joining within gopMaxReplayAge receives [IDR, P2, P3] on P3.
	_, ch2 := attachTestChild(t, recv)
	g.write(recv, pFrame3, false)
	require.Equal(t, idrFrame, <-ch2)
	require.Equal(t, pFrame2, <-ch2)
	require.Equal(t, pFrame3, <-ch2)

	// New subscriber joining when GOP is >gopMaxReplayAge must wait for next IDR
	// rather than replaying a stale multi-second GOP + orphan P-frames.
	_, ch3 := attachTestChild(t, recv)
	g.keyAt = time.Now().Add(-(gopMaxReplayAge + 100*time.Millisecond))
	pStale := &core.Packet{Header: rtp.Header{Timestamp: 5000}, Payload: []byte{0, 0, 0, 2, 0x41, 0x04}}
	g.write(recv, pStale, false)
	select {
	case pkt := <-ch3:
		t.Fatalf("stale late joiner received pre-IDR packet %+v", pkt)
	case <-time.After(25 * time.Millisecond):
	}

	nextIDR := &core.Packet{Header: rtp.Header{Timestamp: 6000}, Payload: []byte{0, 0, 0, 2, 0x65, 0x02}}
	g.write(recv, nextIDR, true)
	require.Equal(t, nextIDR, <-ch3)
}
