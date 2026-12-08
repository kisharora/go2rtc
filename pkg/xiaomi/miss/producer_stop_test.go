package miss

import (
	"encoding/binary"
	"testing"

	"github.com/AlexxIT/go2rtc/pkg/core"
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
