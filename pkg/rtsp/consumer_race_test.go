package rtsp

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/AlexxIT/go2rtc/pkg/core"
	"github.com/pion/rtp"
	"github.com/stretchr/testify/require"
)

func TestAudioPacketWriterDoesNotMutateSharedPacketMarker(t *testing.T) {
	codec := &core.Codec{Name: core.CodecPCMA, PayloadType: 8, ClockRate: 16000}

	makeWriter := func() (core.HandlerFunc, net.Conn, net.Conn) {
		server, client := net.Pipe()
		c := &Conn{conn: server, mode: core.ModePassiveConsumer}
		c.playReady.Store(true)
		return c.packetWriter(codec, 0, 8), server, client
	}

	w1, s1, c1 := makeWriter()
	w2, s2, c2 := makeWriter()
	defer s1.Close()
	defer c1.Close()
	defer s2.Close()
	defer c2.Close()

	got1 := make(chan bool, 10)
	got2 := make(chan bool, 10)
	readLoop := func(r net.Conn, out chan<- bool) {
		_ = r.SetReadDeadline(time.Now().Add(2 * time.Second))
		for i := 0; i < 10; i++ {
			_, pkt, err := tryReadInterleavedRTP(r)
			if err != nil {
				return
			}
			out <- pkt.Marker
		}
	}
	go readLoop(c1, got1)
	go readLoop(c2, got2)

	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		shared := &rtp.Packet{
			Header:  rtp.Header{Version: 2, Marker: false, SequenceNumber: uint16(i), Timestamp: uint32(i * 160)},
			Payload: []byte{1, 2, 3, 4},
		}
		wg.Add(2)
		go func() {
			defer wg.Done()
			w1(shared)
		}()
		go func() {
			defer wg.Done()
			w2(shared)
		}()
		wg.Wait()
		require.False(t, shared.Marker, "packetWriter mutated upstream shared rtp.Packet.Marker")
	}

	for i := 0; i < 10; i++ {
		require.True(t, <-got1)
		require.True(t, <-got2)
	}
}
