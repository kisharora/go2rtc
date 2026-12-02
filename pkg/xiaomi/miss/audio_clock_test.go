package miss

import (
	"bytes"
	"github.com/AlexxIT/go2rtc/pkg/pcm"
	"sync"
	"testing"
)

func TestAudioClockPreservesObservedBillingTimestampGaps(t *testing.T) {
	var clock audioRTPClock
	for i, test := range []struct {
		ms  uint64
		rtp uint32
		gap uint64
	}{
		{10000, 0, 0}, {10040, 640, 0}, {10120, 1920, 640},
		{10240, 3840, 1280}, {10280, 4480, 0},
	} {
		ts, gap, err := clock.timestamp(test.ms, 640, 16000, true)
		if err != nil || ts != test.rtp || gap != test.gap {
			t.Fatalf("frame%d: timestamp=%d gap=%d error=%v", i, ts, gap, err)
		}
	}
	s := clock.snapshot()
	if s.MissingSamples != 1920 || s.Gaps != 2 || s.MaxGapSamples != 1280 {
		t.Fatalf("stats=%+v", s)
	}
}

func TestAudioClockKeepsLegacyModeAndNormalTawaCadence(t *testing.T) {
	for _, source := range []bool{false, true} {
		var clock audioRTPClock
		for i := 0; i < 100; i++ {
			ts, gap, err := clock.timestamp(uint64(10000+i*40), 640, 16000, source)
			if err != nil || ts != uint32(i*640) || gap != 0 {
				t.Fatalf("source=%v frame=%d timestamp=%d gap=%d error=%v", source, i, ts, gap, err)
			}
		}
	}
}

func TestAudioClockAllowsMillisecondRoundingAndRejectsDiscontinuities(t *testing.T) {
	var clock audioRTPClock
	for _, ms := range []uint64{10000, 10047, 10080, 10119, 10160} {
		if _, _, err := clock.timestamp(ms, 640, 16000, true); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range []uint64{0, 9999, ^uint64(0)} {
		var c audioRTPClock
		_, _, _ = c.timestamp(10000, 640, 16000, true)
		if _, _, err := c.timestamp(bad, 640, 16000, true); err == nil {
			t.Fatalf("invalid clock %d accepted", bad)
		}
		if c.snapshot().Discontinuities != 1 {
			t.Fatal(c.snapshot())
		}
	}
}

func TestAudioClockSnapshotsAreRaceSafeAndRTPWraps(t *testing.T) {
	var c audioRTPClock
	c.next = uint64(1)<<32 - 320
	ts, _, err := c.timestamp(0, 640, 16000, false)
	if err != nil || ts != uint32(0xffffffff-319) {
		t.Fatal(ts, err)
	}
	ts, _, err = c.timestamp(0, 640, 16000, false)
	if err != nil || ts != 320 {
		t.Fatal(ts, err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			_ = c.snapshot()
		}
	}()
	for i := 0; i < 1000; i++ {
		_, _, _ = c.timestamp(0, 640, 16000, false)
	}
	wg.Wait()
}

func TestAudioPacketizationConcealsOnlyBoundedObservedGaps(t *testing.T) {
	var c audioRTPClock
	frame := func(ms uint64, seq uint32) *Packet {
		return &Packet{Timestamp: ms, Sequence: seq, Flags: 152, Payload: bytes.Repeat([]byte{0x12}, 640)}
	}
	first, _, err := c.pcmaPackets(frame(10000, 65535), true, true)
	if err != nil || len(first) != 1 || first[0].SequenceNumber != 65535 {
		t.Fatal(first, err)
	}
	out, gap, err := c.pcmaPackets(frame(10120, 65536), true, true)
	if err != nil || gap != 1280 || len(out) != 3 {
		t.Fatal(len(out), gap, err)
	}
	for i, pkt := range out {
		if pkt.SequenceNumber != uint16(i) || pkt.Timestamp != uint32((i+1)*640) {
			t.Fatalf("%d: %+v", i, pkt.Header)
		}
		if i < 2 {
			for _, b := range pkt.Payload {
				if pcm.PCMAtoPCM(b) != 8 {
					t.Fatalf("non-silent G711 value: %d", b)
				}
			}
		} else if !bytes.Equal(pkt.Payload, bytes.Repeat([]byte{0x12}, 640)) {
			t.Fatal("real audio changed")
		}
	}
	if c.snapshot().ConcealedSamples != 1280 {
		t.Fatal(c.snapshot())
	}
}

func TestSourceAudioWithoutConcealmentAndLegacyDoNotFabricatePackets(t *testing.T) {
	for _, source := range []bool{false, true} {
		var c audioRTPClock
		for i, ms := range []uint64{10000, 10120} {
			out, _, err := c.pcmaPackets(&Packet{Timestamp: ms, Sequence: uint32(i), Flags: 152, Payload: make([]byte, 640)}, source, false)
			if err != nil || len(out) != 1 {
				t.Fatal(out, err)
			}
		}
		if c.snapshot().ConcealedSamples != 0 {
			t.Fatal(c.snapshot())
		}
	}
}

func TestAudioClockRejectsRateChangeWithoutChangingSnapshotRate(t *testing.T) {
	var c audioRTPClock
	_, _, _ = c.timestamp(10000, 640, 16000, true)
	if _, _, err := c.timestamp(10040, 320, 8000, true); err == nil {
		t.Fatal("rate change accepted")
	}
	if c.snapshot().SampleRate != 16000 {
		t.Fatal(c.snapshot())
	}
}

// A real missing-audio interval must not return an error to Producer.Start,
// where it would unnecessarily close the still-healthy video transport.
func TestLongAudioGapKeepsSourceTimelineWithoutSilenceBurst(t *testing.T) {
	for _, conceal := range []bool{false, true} {
		var c audioRTPClock
		frame := func(ms uint64) *Packet { return &Packet{Timestamp: ms, Flags: 152, Payload: make([]byte, 640)} }
		if _, _, err := c.pcmaPackets(frame(10000), true, conceal); err != nil {
			t.Fatal(err)
		}
		out, gap, err := c.pcmaPackets(frame(14040), true, conceal)
		if err != nil || gap != 64000 || len(out) != 1 || out[0].Timestamp != 64640 {
			t.Fatalf("gap=%d packets=%d err=%v", gap, len(out), err)
		}
		out, gap, err = c.pcmaPackets(frame(14080), true, conceal)
		if err != nil || gap != 0 || len(out) != 1 || out[0].Timestamp != 65280 {
			t.Fatal(gap, err)
		}
		state := c.snapshot()
		if state.LongGaps != 1 || state.UnconcealedSamples != 64000 || state.ConcealedSamples != 0 || state.Discontinuities != 0 {
			t.Fatal(state)
		}
	}
}

func TestOverlappingAudioPacketDoesNotEndVideoOrInventAudio(t *testing.T) {
	var c audioRTPClock
	frame := func(ms uint64, seq uint32) *Packet {
		return &Packet{Timestamp: ms, Sequence: seq, Flags: 152, Payload: bytes.Repeat([]byte{0x12}, 640)}
	}
	out, gap, err := c.pcmaPackets(frame(10000, 10), true, true)
	if err != nil || gap != 0 || len(out) != 1 || out[0].Timestamp != 0 || out[0].SequenceNumber != 10 {
		t.Fatalf("initial packet %v/%d/%v", out, gap, err)
	}
	out, gap, err = c.pcmaPackets(frame(10005, 11), true, true)
	if err != nil || gap != 0 || len(out) != 0 {
		t.Fatalf("overlap terminated producer or invented audio: %v/%d/%v", out, gap, err)
	}
	out, gap, err = c.pcmaPackets(frame(10040, 12), true, true)
	if err != nil || gap != 0 || len(out) != 1 || out[0].Timestamp != 640 || out[0].SequenceNumber != 11 {
		t.Fatalf("valid packet did not resume original clock: %v/%d/%v", out, gap, err)
	}
	s := c.snapshot()
	if s.DroppedOverlapPackets != 1 || s.Discontinuities != 1 || s.ConcealedSamples != 0 {
		t.Fatalf("drop not reported accurately: %+v", s)
	}
	if _, _, err = c.pcmaPackets(frame(0, 13), true, true); err == nil {
		t.Fatal("unavailable source clock silently accepted")
	}
}
