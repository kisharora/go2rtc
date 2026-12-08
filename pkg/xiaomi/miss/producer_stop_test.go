package miss

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/AlexxIT/go2rtc/pkg/core"
	"github.com/AlexxIT/go2rtc/pkg/xiaomi/crypto"
)

func testAVCC(nalus ...[]byte) []byte {
	var out []byte
	for _, n := range nalus {
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(n)))
		out = append(out, lenBuf[:]...)
		out = append(out, n...)
	}
	return out
}

func TestRefreshVideoCodecParamsUpdatesFmtpOnKeyframeChange(t *testing.T) {
	codec := &core.Codec{Name: core.CodecH265, ClockRate: 90000, FmtpLine: "profile-id=1;sprop-vps=OLD;sprop-sps=OLD;sprop-pps=OLD"}
	// NAL types for H265: (b0 >> 1) & 0x3F: 32=VPS (0x40), 33=SPS (0x42), 34=PPS (0x44), 19=IDR (0x26)
	avcc := testAVCC(
		[]byte{0x40, 0x01, 0x0c, 0x01},
		[]byte{0x42, 0x01, 0x01, 0x02},
		[]byte{0x44, 0x01, 0xc1, 0x73},
		[]byte{0x26, 0x01, 0xaf},
	)
	refreshVideoCodecParams(codec, core.CodecH265, avcc)
	want := "profile-id=1;sprop-vps=QAEMAQ==;sprop-sps=QgEBAg==;sprop-pps=RAHBcw=="
	if codec.FmtpLine != want {
		t.Fatalf("FmtpLine = %q, want %q", codec.FmtpLine, want)
	}
}

type stopTestConn struct {
	Conn
	version          string
	commands, closes int
}

func (c *stopTestConn) Version() string                   { return c.version }
func (c *stopTestConn) WriteCommand(uint32, []byte) error { c.commands++; return nil }
func (c *stopTestConn) Close() error                      { c.closes++; return nil }

func TestCS2StopClosesOnlyItsSession(t *testing.T) {
	conn := &stopTestConn{version: "CS2"}
	client := &Client{Conn: conn, key: make([]byte, 32)}
	p := &Producer{Connection: core.Connection{Transport: client}, client: client}
	if err := p.Stop(); err != nil {
		t.Fatal(err)
	}
	if conn.commands != 0 {
		t.Fatal("CS2 close sent a global video-stop command")
	}
	if conn.closes != 1 {
		t.Fatalf("closed sessions = %d", conn.closes)
	}
}

func TestNonCS2StopKeepsExplicitVideoStop(t *testing.T) {
	conn := &stopTestConn{version: "TUTK"}
	client := &Client{Conn: conn, key: make([]byte, 32)}
	p := &Producer{Connection: core.Connection{Transport: client}, client: client}
	if err := p.Stop(); err != nil {
		t.Fatal(err)
	}
	if conn.commands != 1 || conn.closes != 1 {
		t.Fatalf("commands=%d closes=%d", conn.commands, conn.closes)
	}
}

type audioIsolationTestConn struct{ stopTestConn }

func (c *audioIsolationTestConn) ReadPacket() ([]byte, []byte, error) {
	return nil, nil, io.EOF
}

func (c *audioIsolationTestConn) SetDeadline(time.Time) error { return nil }

func TestProducerIgnoresAudioClockDiscontinuityWithoutAudioListeners(t *testing.T) {
	videoCodec := &core.Codec{Name: core.CodecH264, PayloadType: core.PayloadTypeRAW, ClockRate: 90000}
	audioCodec := &core.Codec{Name: core.CodecPCMA, PayloadType: 8, ClockRate: 16000}
	videoRecv := core.NewReceiver(&core.Media{}, videoCodec)
	audioRecv := core.NewReceiver(&core.Media{}, audioCodec)
	_, videoCh := attachTestChild(t, videoRecv)

	conn := &audioIsolationTestConn{stopTestConn: stopTestConn{version: "CS2"}}
	client := &Client{Conn: conn, key: make([]byte, 32)}
	p := &Producer{
		Connection: core.Connection{
			Transport: client,
			Receivers: []*core.Receiver{videoRecv, audioRecv},
		},
		client:         client,
		opened:         time.Now(),
		sourceAudioPTS: true,
		pending: []*Packet{
			{CodecID: codecH264, Sequence: 1, Timestamp: 1000, Payload: []byte{0, 0, 0, 1, 0x65, 0x01}},
			// Timestamp=0 triggers an invalid audio clock error if processed.
			{CodecID: codecPCMA, Sequence: 2, Timestamp: 0, Flags: 152, Payload: make([]byte, 640)},
			{CodecID: codecH264, Sequence: 3, Timestamp: 1040, Payload: []byte{0, 0, 0, 1, 0x41, 0x02}},
		},
	}

	err := p.Start()
	if !errors.Is(err, io.EOF) {
		t.Fatalf("Producer.Start() err = %v, want io.EOF", err)
	}
	if got := <-videoCh; got.Timestamp == 0 {
		t.Fatalf("unexpected first video packet: %+v", got)
	}
	if got := <-videoCh; got.Timestamp == 0 {
		t.Fatalf("unexpected second video packet: %+v", got)
	}
}

type probeVideoOnlyConn struct {
	stopTestConn
	sent     bool
	deadline time.Time
	key      []byte
}

func (c *probeVideoOnlyConn) SetDeadline(t time.Time) error {
	c.deadline = t
	return nil
}

func (c *probeVideoOnlyConn) ReadPacket() ([]byte, []byte, error) {
	if !c.sent {
		c.sent = true
		sps := []byte{0, 0, 0, 1, 0x67, 0x64, 0x00, 0x1f, 0xac, 0xd9, 0x40, 0x50, 0x05, 0xbb, 0x01, 0x10}
		enc, err := crypto.Encode(sps, c.key)
		if err != nil {
			return nil, nil, err
		}
		hdr := make([]byte, hdrSize)
		binary.LittleEndian.PutUint32(hdr[4:], codecH264)
		binary.LittleEndian.PutUint32(hdr[8:], 1)
		binary.LittleEndian.PutUint64(hdr[16:], 1000)
		return hdr, enc, nil
	}
	return nil, nil, &net.OpError{Op: "read", Net: "udp", Err: os.ErrDeadlineExceeded}
}

func TestProbeContinuesVideoOnlyWhenAudioAbsentPastGrace(t *testing.T) {
	key := make([]byte, 32)
	conn := &probeVideoOnlyConn{stopTestConn: stopTestConn{version: "CS2"}, key: key}
	client := &Client{Conn: conn, key: key}
	medias, pending, err := probe(client, true, "test", time.Now())
	if err != nil {
		t.Fatalf("probe() failed when audio missing past grace: %v", err)
	}
	if len(medias) != 1 || medias[0].Kind != core.KindVideo {
		t.Fatalf("expected 1 video media only, got %+v", medias)
	}
	if len(pending) != 1 {
		t.Fatalf("expected 1 pending video packet, got %d", len(pending))
	}
}
