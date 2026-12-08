package rtsp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/AlexxIT/go2rtc/pkg/core"
	"github.com/pion/rtp"
	"github.com/stretchr/testify/require"
)

func tryReadInterleavedRTP(r io.Reader) (byte, *rtp.Packet, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	if hdr[0] != '$' {
		return 0, nil, fmt.Errorf("unexpected framing byte %#x", hdr[0])
	}
	size := binary.BigEndian.Uint16(hdr[2:4])
	payload := make([]byte, size)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	var pkt rtp.Packet
	if err := pkt.Unmarshal(payload); err != nil {
		return 0, nil, err
	}
	return hdr[1], &pkt, nil
}

func readInterleavedRTP(t *testing.T, r io.Reader) (byte, *rtp.Packet) {
	t.Helper()
	ch, pkt, err := tryReadInterleavedRTP(r)
	require.NoError(t, err)
	return ch, pkt
}

func makeAVCC(nal ...[]byte) []byte {
	var out []byte
	for _, n := range nal {
		var sz [4]byte
		binary.BigEndian.PutUint32(sz[:], uint32(len(n)))
		out = append(out, sz[:]...)
		out = append(out, n...)
	}
	return out
}

func TestPrePlayKeyframesPreservedThroughSetupRace(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()

	c := &Conn{
		conn: serverConn,
		mode: core.ModePassiveConsumer,
	}
	codec := &core.Codec{Name: core.CodecH264, PayloadType: 96, ClockRate: 90000}
	w := c.packetWriter(codec, 0, 96)

	// Feed parameter sets + IDR + P-frame while still in DESCRIBE/SETUP (before PLAY).
	w(&rtp.Packet{Header: rtp.Header{Timestamp: 9000, Marker: false}, Payload: []byte{0x67, 0x64, 0x00, 0x1f}})
	w(&rtp.Packet{Header: rtp.Header{Timestamp: 9000, Marker: false}, Payload: []byte{0x68, 0xee, 0x3c, 0x80}})
	w(&rtp.Packet{Header: rtp.Header{Timestamp: 9000, Marker: true}, Payload: []byte{0x65, 0x88, 0x84, 0x21}})
	w(&rtp.Packet{Header: rtp.Header{Timestamp: 12000, Marker: true}, Payload: []byte{0x41, 0x9a, 0x01, 0x02}})

	// Nothing may hit the wire prior to PLAY.
	_ = clientConn.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	var peek [1]byte
	_, err := clientConn.Read(peek[:])
	require.Error(t, err)
	var netErr net.Error
	require.True(t, errors.As(err, &netErr) && netErr.Timeout())
	_ = clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))

	done := make(chan []*rtp.Packet, 1)
	readErr := make(chan error, 1)
	go func() {
		var got []*rtp.Packet
		for range 4 {
			ch, pkt, rerr := tryReadInterleavedRTP(clientConn)
			if rerr != nil {
				readErr <- rerr
				return
			}
			if ch != 0 {
				readErr <- fmt.Errorf("unexpected channel %d", ch)
				return
			}
			got = append(got, pkt)
		}
		done <- got
	}()

	c.playReady.Store(true)
	c.flushOnPlay()

	var got []*rtp.Packet
	select {
	case got = <-done:
	case rerr := <-readErr:
		require.NoError(t, rerr)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for flushed pre-PLAY GOP")
	}
	require.Equal(t, byte(7), got[0].Payload[0]&0x1f)
	require.Equal(t, byte(8), got[1].Payload[0]&0x1f)
	require.Equal(t, byte(5), got[2].Payload[0]&0x1f)
	require.Equal(t, byte(1), got[3].Payload[0]&0x1f)
}

func TestLateJoinerDropsOrphanPFramesUntilIDR(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()

	c := &Conn{
		conn: serverConn,
		mode: core.ModePassiveConsumer,
	}
	c.playReady.Store(true)

	h265Codec := &core.Codec{Name: core.CodecH265, PayloadType: 96, ClockRate: 90000}
	w := c.packetWriter(h265Codec, 0, 96)

	gotCh := make(chan byte, 8)
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for {
			var hdr [4]byte
			if _, err := io.ReadFull(clientConn, hdr[:]); err != nil {
				return
			}
			size := binary.BigEndian.Uint16(hdr[2:4])
			payload := make([]byte, size)
			if _, err := io.ReadFull(clientConn, payload); err != nil {
				return
			}
			var pkt rtp.Packet
			if err := pkt.Unmarshal(payload); err != nil {
				return
			}
			gotCh <- (pkt.Payload[0] >> 1) & 0x3f
		}
	}()
	t.Cleanup(func() {
		_ = clientConn.Close()
		_ = serverConn.Close()
		<-readerDone
	})

	// Orphan P-frame (NAL 1) and even SPS-before-P-frame (NAL 33 + NAL 1) must stay blocked.
	w(&rtp.Packet{Header: rtp.Header{Timestamp: 3000, Marker: true}, Payload: []byte{0x02, 0x01, 0xaa}})
	w(&rtp.Packet{Header: rtp.Header{Timestamp: 6000, Marker: false}, Payload: []byte{0x42, 0x01, 0xbb}})
	w(&rtp.Packet{Header: rtp.Header{Timestamp: 6000, Marker: true}, Payload: []byte{0x02, 0x01, 0xcc}})

	select {
	case nal := <-gotCh:
		t.Fatalf("unexpected pre-IDR NAL %d leaked to late joiner", nal)
	case <-time.After(40 * time.Millisecond):
	}

	// Real VPS + SPS + IDR (NAL 32 + 33 + 19) followed by P (NAL 1) must open gate cleanly.
	w(&rtp.Packet{Header: rtp.Header{Timestamp: 9000, Marker: false}, Payload: []byte{0x40, 0x01, 0x01}})
	w(&rtp.Packet{Header: rtp.Header{Timestamp: 9000, Marker: false}, Payload: []byte{0x42, 0x01, 0x02}})
	w(&rtp.Packet{Header: rtp.Header{Timestamp: 9000, Marker: true}, Payload: []byte{0x26, 0x01, 0x03}})
	w(&rtp.Packet{Header: rtp.Header{Timestamp: 12000, Marker: true}, Payload: []byte{0x02, 0x01, 0x04}})

	var got []byte
	for range 4 {
		select {
		case nal := <-gotCh:
			got = append(got, nal)
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for post-IDR packets, got %v", got)
		}
	}
	require.Equal(t, []byte{32, 33, 19, 1}, got)
}

func TestAVCCSenderOverflowSnapsToKeyframeAndClosedWriteStops(t *testing.T) {
	codec := &core.Codec{Name: core.CodecH264, PayloadType: core.PayloadTypeRAW, ClockRate: 90000}
	sender := core.NewSender(&core.Media{}, codec)
	sender.IsKeyframe = func(pkt *core.Packet) bool {
		return isVideoKeyframePacket(codec, pkt)
	}
	release := make(chan struct{})
	delivered := make(chan *core.Packet, 128)
	sender.Handler = func(pkt *core.Packet) {
		<-release
		delivered <- pkt
	}
	sender.Start()
	defer sender.Close()

	// Fill sender buffer past 96 AVCC packets: P-frames after overflow must be dropped
	// until an AVCC IDR arrives, keeping glass-to-glass latency bounded on keyframes.
	pPkt := &core.Packet{Payload: makeAVCC([]byte{0x41, 0x01, 0x02})}
	idrPkt := &core.Packet{Payload: makeAVCC([]byte{0x67, 0x64, 0x00, 0x1f}, []byte{0x65, 0x88, 0x01})}

	sender.Input(idrPkt)
	for range 100 {
		sender.Input(pPkt)
	}
	require.Greater(t, sender.Drops, 0)
	// Next P-frames while waitKeyframe==true are dropped; next IDR resumes queueing.
	dropsBefore := sender.Drops
	sender.Input(pPkt)
	require.Greater(t, sender.Drops, dropsBefore)
	sender.Input(idrPkt)
	require.Greater(t, sender.Packets, 96)

	close(release)

	// Verify write failure closes the RTSP consumer socket cleanly.
	serverConn, clientConn := net.Pipe()
	clientConn.Close()
	c := &Conn{conn: serverConn, mode: core.ModePassiveConsumer, state: StatePlay}
	c.playReady.Store(true)
	w := c.packetWriter(&core.Codec{Name: core.CodecH264, PayloadType: 96, ClockRate: 90000}, 0, 96)
	w(&rtp.Packet{Header: rtp.Header{Timestamp: 9000, Marker: true}, Payload: []byte{0x65, 0x88, 0x01}})
	require.True(t, c.closed.Load())
}

func TestPassiveProducerRecordStartsAndReceivesRTP(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()

	c := NewServer(serverConn)

	acceptErr := make(chan error, 1)
	go func() {
		acceptErr <- c.Accept()
	}()

	sdp := "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=test\r\nt=0 0\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\na=control:streamid=0\r\n"
	req := fmt.Sprintf("OPTIONS rtsp://127.0.0.1/test_sd RTSP/1.0\r\nCSeq: 1\r\n\r\n"+
		"ANNOUNCE rtsp://127.0.0.1/test_sd RTSP/1.0\r\nCSeq: 2\r\nContent-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s"+
		"SETUP rtsp://127.0.0.1/test_sd/streamid=0 RTSP/1.0\r\nCSeq: 3\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n"+
		"RECORD rtsp://127.0.0.1/test_sd RTSP/1.0\r\nCSeq: 4\r\nRange: npt=0.000-\r\n\r\n", len(sdp), sdp)

	doneRead := make(chan struct{})
	go func() {
		defer close(doneRead)
		buf := make([]byte, 4096)
		for {
			_ = clientConn.SetReadDeadline(time.Now().Add(time.Second))
			if _, err := clientConn.Read(buf); err != nil {
				return
			}
		}
	}()

	_, err := clientConn.Write([]byte(req))
	require.NoError(t, err)
	require.NoError(t, <-acceptErr)
	require.Equal(t, StateSetup, c.state)

	got := make(chan *core.Packet, 1)
	recv := c.Receivers[0]
	sender := core.NewSender(recv.Media, recv.Codec)
	sender.Handler = func(pkt *core.Packet) {
		got <- pkt
	}
	sender.HandleRTP(recv)
	defer sender.Close()

	startDone := make(chan error, 1)
	go func() {
		startDone <- c.Start()
	}()

	pkt := rtp.Packet{
		Header: rtp.Header{
			Version:        2,
			Marker:         true,
			PayloadType:    96,
			SequenceNumber: 7,
			Timestamp:      9000,
		},
		Payload: []byte{0x65, 0x88, 0x84, 0x21},
	}
	raw, err := pkt.Marshal()
	require.NoError(t, err)
	frame := make([]byte, 4+len(raw))
	frame[0] = '$'
	frame[1] = 0
	binary.BigEndian.PutUint16(frame[2:4], uint16(len(raw)))
	copy(frame[4:], raw)

	_, err = clientConn.Write(frame)
	require.NoError(t, err)

	select {
	case p := <-got:
		require.Equal(t, uint16(7), p.SequenceNumber)
		require.Equal(t, []byte{0x65, 0x88, 0x84, 0x21}, p.Payload)
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for RTP packet from passive producer after RECORD")
	}

	_ = clientConn.Close()
	_ = serverConn.Close()
	<-startDone
	<-doneRead
}

func feedHEVCFUKeyframes(ts uint32, fragments int, payloadBytes int, w func(*rtp.Packet)) {
	w(&rtp.Packet{Header: rtp.Header{Timestamp: ts, Marker: false}, Payload: []byte{0x40, 0x01, 0x01}}) // VPS
	w(&rtp.Packet{Header: rtp.Header{Timestamp: ts, Marker: false}, Payload: []byte{0x42, 0x01, 0x02}}) // SPS
	w(&rtp.Packet{Header: rtp.Header{Timestamp: ts, Marker: false}, Payload: []byte{0x44, 0x01, 0x03}}) // PPS
	for i := 0; i < fragments; i++ {
		buf := make([]byte, payloadBytes)
		buf[0] = 49 << 1 // H265 FU NAL 49
		buf[1] = 0x01
		switch {
		case i == 0:
			buf[2] = 0x80 | 19 // S=1, IDR_W_RADL
		case i == fragments-1:
			buf[2] = 0x40 | 19 // E=1
		default:
			buf[2] = 19
		}
		w(&rtp.Packet{
			Header:  rtp.Header{Timestamp: ts, Marker: i == fragments-1},
			Payload: buf,
		})
	}
}

func TestPrePlayLargeFragmentedIDRPreservedThroughSetupRace(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()

	c := &Conn{
		conn: serverConn,
		mode: core.ModePassiveConsumer,
	}
	codec := &core.Codec{Name: core.CodecH265, PayloadType: 96, ClockRate: 90000}
	w := c.packetWriter(codec, 0, 96)

	const fragments = 150 // > old 75-packet cap (~210 KB keyframe)
	feedHEVCFUKeyframes(9000, fragments, 1400, w)
	w(&rtp.Packet{Header: rtp.Header{Timestamp: 12000, Marker: true}, Payload: []byte{0x02, 0x01, 0x04}})

	wantCount := 3 + fragments + 1
	done := make(chan []*rtp.Packet, 1)
	readErr := make(chan error, 1)
	go func() {
		var got []*rtp.Packet
		for range wantCount {
			ch, pkt, err := tryReadInterleavedRTP(clientConn)
			if err != nil {
				readErr <- err
				return
			}
			if ch != 0 {
				readErr <- fmt.Errorf("unexpected channel %d", ch)
				return
			}
			got = append(got, pkt)
		}
		done <- got
	}()

	c.playReady.Store(true)
	c.flushOnPlay()

	var got []*rtp.Packet
	select {
	case got = <-done:
	case err := <-readErr:
		require.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for flushed pre-PLAY fragmented IDR")
	}
	require.Len(t, got, wantCount)
	require.Equal(t, byte(32), (got[0].Payload[0]>>1)&0x3f)
	require.Equal(t, byte(33), (got[1].Payload[0]>>1)&0x3f)
	require.Equal(t, byte(34), (got[2].Payload[0]>>1)&0x3f)
	require.Equal(t, byte(49), (got[2+fragments].Payload[0]>>1)&0x3f)
	require.True(t, got[2+fragments].Marker)
	require.Equal(t, byte(1), (got[wantCount-1].Payload[0]>>1)&0x3f)
}

func TestPrePlayOverflowClearsPartialGopAndWaitsForFreshIDR(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()

	c := &Conn{
		conn: serverConn,
		mode: core.ModePassiveConsumer,
	}
	codec := &core.Codec{Name: core.CodecH265, PayloadType: 96, ClockRate: 90000}
	w := c.packetWriter(codec, 0, 96)

	// Exceed maxPrePlayBytes (2 MB): 1600 fragments * 1400 B = 2.24 MB.
	feedHEVCFUKeyframes(9000, 1600, 1400, w)

	gotCh := make(chan byte, 16)
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for {
			var hdr [4]byte
			if _, err := io.ReadFull(clientConn, hdr[:]); err != nil {
				return
			}
			size := binary.BigEndian.Uint16(hdr[2:4])
			payload := make([]byte, size)
			if _, err := io.ReadFull(clientConn, payload); err != nil {
				return
			}
			var pkt rtp.Packet
			if err := pkt.Unmarshal(payload); err != nil {
				return
			}
			gotCh <- (pkt.Payload[0] >> 1) & 0x3f
		}
	}()
	t.Cleanup(func() {
		_ = clientConn.Close()
		_ = serverConn.Close()
		<-readerDone
	})

	c.playReady.Store(true)
	c.flushOnPlay()

	// Orphan P-frame must also stay blocked because truncated GOP was discarded.
	w(&rtp.Packet{Header: rtp.Header{Timestamp: 12000, Marker: true}, Payload: []byte{0x02, 0x01, 0x04}})
	select {
	case nal := <-gotCh:
		t.Fatalf("unexpected NAL %d after pre-PLAY overflow", nal)
	case <-time.After(40 * time.Millisecond):
	}

	// Fresh complete IDR opens gate cleanly.
	w(&rtp.Packet{Header: rtp.Header{Timestamp: 15000, Marker: false}, Payload: []byte{0x40, 0x01, 0x01}})
	w(&rtp.Packet{Header: rtp.Header{Timestamp: 15000, Marker: false}, Payload: []byte{0x42, 0x01, 0x02}})
	w(&rtp.Packet{Header: rtp.Header{Timestamp: 15000, Marker: true}, Payload: []byte{0x26, 0x01, 0x03}})

	var got []byte
	for range 3 {
		got = append(got, <-gotCh)
	}
	require.Equal(t, []byte{32, 33, 19}, got)
}

func TestPassiveConsumerAudioGatedUntilVideoIDRAndAudioOnlyImmediate(t *testing.T) {
	t.Run("video+audio gates audio until video keyframe", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		defer serverConn.Close()
		defer clientConn.Close()

		c := NewServer(serverConn)
		videoCodec := &core.Codec{Name: core.CodecH265, ClockRate: 90000, PayloadType: 96}
		audioCodec := &core.Codec{Name: core.CodecPCMA, ClockRate: 8000, PayloadType: 8}
		vRecv := core.NewReceiver(&core.Media{Kind: core.KindVideo, Direction: core.DirectionRecvonly}, videoCodec)
		aRecv := core.NewReceiver(&core.Media{Kind: core.KindAudio, Direction: core.DirectionRecvonly}, audioCodec)
		defer vRecv.Close()
		defer aRecv.Close()
		c.Listen(func(msg any) {
			if msg == MethodDescribe {
				require.NoError(t, c.AddTrack(&core.Media{Kind: core.KindVideo, Direction: core.DirectionRecvonly}, videoCodec, vRecv))
				require.NoError(t, c.AddTrack(&core.Media{Kind: core.KindAudio, Direction: core.DirectionRecvonly}, audioCodec, aRecv))
			}
		})

		req := "DESCRIBE rtsp://127.0.0.1/gate RTSP/1.0\r\nCSeq: 1\r\n\r\n" +
			"SETUP rtsp://127.0.0.1/gate/trackID=0 RTSP/1.0\r\nCSeq: 2\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n" +
			"SETUP rtsp://127.0.0.1/gate/trackID=1 RTSP/1.0\r\nCSeq: 3\r\nTransport: RTP/AVP/TCP;unicast;interleaved=2-3\r\n\r\n" +
			"PLAY rtsp://127.0.0.1/gate RTSP/1.0\r\nCSeq: 4\r\n\r\n"

		acceptDone := make(chan error, 1)
		go func() { acceptDone <- c.Accept() }()

		_, err := clientConn.Write([]byte(req))
		require.NoError(t, err)

		// Drain 4 RTSP responses before RTP frames arrive.
		buf := make([]byte, 8192)
		var respBytes int
		for bytesContainsCount(buf[:respBytes], []byte("\r\n\r\n")) < 4 {
			n, rerr := clientConn.Read(buf[respBytes:])
			require.NoError(t, rerr)
			respBytes += n
		}
		require.NoError(t, <-acceptDone)

		pktCh := make(chan byte, 8)
		readerDone := make(chan struct{})
		go func() {
			defer close(readerDone)
			for {
				var hdr [4]byte
				if _, err := io.ReadFull(clientConn, hdr[:]); err != nil {
					return
				}
				size := binary.BigEndian.Uint16(hdr[2:4])
				payload := make([]byte, size)
				if _, err := io.ReadFull(clientConn, payload); err != nil {
					return
				}
				pktCh <- hdr[1]
			}
		}()
		t.Cleanup(func() {
			_ = clientConn.Close()
			_ = serverConn.Close()
			<-readerDone
		})

		// Pre-keyframe audio + P-frame must NOT emit before video IDR!
		aRecv.WriteRTP(&rtp.Packet{Header: rtp.Header{Timestamp: 800}, Payload: make([]byte, 160)})
		vRecv.WriteRTP(&rtp.Packet{Header: rtp.Header{Timestamp: 3000, Marker: true}, Payload: []byte{0x02, 0x01, 0xaa}})
		aRecv.WriteRTP(&rtp.Packet{Header: rtp.Header{Timestamp: 1600}, Payload: make([]byte, 160)})

		select {
		case ch := <-pktCh:
			t.Fatalf("unexpected pre-IDR packet on channel %d", ch)
		case <-time.After(40 * time.Millisecond):
		}

		// Video IDR opens both video and subsequent audio!
		vRecv.WriteRTP(&rtp.Packet{Header: rtp.Header{Timestamp: 9000, Marker: true}, Payload: []byte{0x26, 0x01, 0x03}})
		require.Equal(t, byte(0), <-pktCh)

		aRecv.WriteRTP(&rtp.Packet{Header: rtp.Header{Timestamp: 2400}, Payload: make([]byte, 160)})
		require.Equal(t, byte(2), <-pktCh)
	})

	t.Run("audio-only setup streams audio immediately", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		defer serverConn.Close()
		defer clientConn.Close()

		c := NewServer(serverConn)
		videoCodec := &core.Codec{Name: core.CodecH265, ClockRate: 90000, PayloadType: 96}
		audioCodec := &core.Codec{Name: core.CodecPCMA, ClockRate: 8000, PayloadType: 8}
		vRecv := core.NewReceiver(&core.Media{Kind: core.KindVideo, Direction: core.DirectionRecvonly}, videoCodec)
		aRecv := core.NewReceiver(&core.Media{Kind: core.KindAudio, Direction: core.DirectionRecvonly}, audioCodec)
		defer vRecv.Close()
		defer aRecv.Close()
		c.Listen(func(msg any) {
			if msg == MethodDescribe {
				require.NoError(t, c.AddTrack(&core.Media{Kind: core.KindVideo, Direction: core.DirectionRecvonly}, videoCodec, vRecv))
				require.NoError(t, c.AddTrack(&core.Media{Kind: core.KindAudio, Direction: core.DirectionRecvonly}, audioCodec, aRecv))
			}
		})

		req := "DESCRIBE rtsp://127.0.0.1/gate?audio RTSP/1.0\r\nCSeq: 1\r\n\r\n" +
			"SETUP rtsp://127.0.0.1/gate/trackID=1?audio RTSP/1.0\r\nCSeq: 2\r\nTransport: RTP/AVP/TCP;unicast;interleaved=2-3\r\n\r\n" +
			"PLAY rtsp://127.0.0.1/gate?audio RTSP/1.0\r\nCSeq: 3\r\n\r\n"

		acceptDone := make(chan error, 1)
		go func() { acceptDone <- c.Accept() }()
		_, err := clientConn.Write([]byte(req))
		require.NoError(t, err)

		buf := make([]byte, 8192)
		var respBytes int
		for bytesContainsCount(buf[:respBytes], []byte("\r\n\r\n")) < 3 {
			n, rerr := clientConn.Read(buf[respBytes:])
			require.NoError(t, rerr)
			respBytes += n
		}
		require.NoError(t, <-acceptDone)

		aRecv.WriteRTP(&rtp.Packet{Header: rtp.Header{Timestamp: 800}, Payload: make([]byte, 160)})
		ch, _ := readInterleavedRTP(t, clientConn)
		require.Equal(t, byte(2), ch)
	})
}

func bytesContainsCount(b, sep []byte) int {
	n := 0
	for len(b) >= len(sep) {
		found := -1
		for i := 0; i <= len(b)-len(sep); i++ {
			match := true
			for j := range sep {
				if b[i+j] != sep[j] {
					match = false
					break
				}
			}
			if match {
				found = i
				break
			}
		}
		if found < 0 {
			break
		}
		n++
		b = b[found+len(sep):]
	}
	return n
}
