package miss

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"sync"

	"github.com/AlexxIT/go2rtc/pkg/core"
	"github.com/AlexxIT/go2rtc/pkg/pcm"
	"github.com/pion/rtp"
)

var errAudioClockOverlap = errors.New("miss: audio source clock overlaps prior audio")

type audioClockStats struct {
	Mode                  string `json:"mode"`
	Packets               uint64 `json:"packets"`
	Gaps                  uint64 `json:"gaps"`
	MissingSamples        uint64 `json:"missing_samples"`
	MaxGapSamples         uint64 `json:"max_gap_samples"`
	SampleRate            uint32 `json:"sample_rate"`
	ConcealedSamples      uint64 `json:"concealed_samples"`
	Discontinuities       uint64 `json:"discontinuities"`
	DroppedOverlapPackets uint64 `json:"dropped_overlap_packets"`
	LongGaps              uint64 `json:"long_gaps"`
	UnconcealedSamples    uint64 `json:"unconcealed_samples"`
}

// Camera timestamps may contain real gaps between adjacent 40 ms G.711
// packets. Counting samples alone deletes those gaps and makes audio fall
// behind video. Source mode preserves them in RTP. Optional silence concealment
// is reported separately and cannot recover missing sound.
type audioRTPClock struct {
	mu                     sync.Mutex
	originMS, lastMS, next uint64
	initialized            bool
	outputSeq              uint16
	sequenceInitialized    bool
	stats                  audioClockStats
}

func (c *audioRTPClock) timestamp(sourceMS uint64, samples, rate uint32, source bool) (uint32, uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stats.Packets++
	if !source {
		c.stats.SampleRate = rate
		c.stats.Mode = "sample_count"
		ts := uint32(c.next)
		c.next += uint64(samples)
		return ts, 0, nil
	}
	c.stats.Mode = "source_pts"
	fail := func(reason string) (uint32, uint64, error) {
		c.stats.Discontinuities++
		return 0, 0, fmt.Errorf("miss: audio source clock %s", reason)
	}
	if sourceMS == 0 || rate == 0 || samples == 0 {
		return fail("unavailable")
	}
	if c.initialized && c.stats.SampleRate != 0 && c.stats.SampleRate != rate {
		return fail("sample rate changed")
	}
	if !c.initialized {
		c.initialized = true
		c.originMS = sourceMS
		c.lastMS = sourceMS
	}
	if sourceMS < c.lastMS {
		return fail("moved backwards")
	}
	c.stats.SampleRate = rate
	elapsedMS := sourceMS - c.originMS
	// No multiplication on an unbounded/untrusted camera clock.
	if elapsedMS > math.MaxUint64/uint64(rate) {
		return fail("exceeds timestamp range")
	}
	desired := elapsedMS * uint64(rate) / 1000
	// The observed camera clock has +/-7 ms jitter (47 then 33 ms),
	// as well as real missing 40/80/120 ms intervals. Ignore sub-20 ms
	// rounding around the sample clock rather than repeatedly inserting gaps.
	tolerance := uint64(rate) / 50
	if desired < c.next {
		if c.next-desired > tolerance {
			c.stats.Discontinuities++
			return 0, 0, errAudioClockOverlap
		}
		desired = c.next
	} else if desired-c.next <= tolerance {
		desired = c.next
	}
	gap := desired - c.next
	// A forward gap describes missing sound, not a broken video source.
	// Preserve it in RTP without allocating unbounded concealment packets.
	if gap > uint64(rate)*2 {
		c.stats.LongGaps++
	}
	if gap > 0 {
		c.stats.Gaps++
		c.stats.MissingSamples += gap
		if gap > c.stats.MaxGapSamples {
			c.stats.MaxGapSamples = gap
		}
	}
	c.lastMS = sourceMS
	c.next = desired + uint64(samples)
	return uint32(desired), gap, nil
}

func (c *audioRTPClock) snapshot() audioClockStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stats
}

// pcmaPackets keeps the observed source timeline. Optional silence concealment
// fills only measured, bounded timestamp gaps, never repeats old sound. Its
// own RTP sequence is necessary because inserted packets have no camera ID.
func (c *audioRTPClock) pcmaPackets(pkt *Packet, source, conceal bool) ([]*core.Packet, uint64, error) {
	ts, gap, err := c.timestamp(pkt.Timestamp, uint32(len(pkt.Payload)), pkt.SampleRate(), source)
	if errors.Is(err, errAudioClockOverlap) {
		// An overlapping packet contains no new place on the audio timeline.
		// Drop that packet, preserving the last valid clock and RTP sequence.
		// A later valid packet resumes without resetting the video producer.
		c.mu.Lock()
		c.stats.DroppedOverlapPackets++
		c.mu.Unlock()
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.sequenceInitialized {
		c.outputSeq = uint16(pkt.Sequence)
		c.sequenceInitialized = true
	}
	packet := func(timestamp uint32, payload []byte) *core.Packet {
		seq := uint16(pkt.Sequence)
		if source {
			seq = c.outputSeq
			c.outputSeq++
		}
		return &core.Packet{Header: rtp.Header{Version: 2, Marker: true, SequenceNumber: seq, Timestamp: timestamp}, Payload: payload}
	}
	var out []*core.Packet
	if source && conceal && gap > 0 && gap <= uint64(pkt.SampleRate())*2 {
		// Conceal only gaps <=2 s; packetization is <=40 ms and
		// therefore at most fifty small silence packets per source packet.
		for remaining := gap; remaining > 0; {
			size := uint64(pkt.SampleRate() / 25)
			if remaining < size {
				size = remaining
			}
			out = append(out, packet(ts-uint32(remaining), bytes.Repeat([]byte{pcm.PCMtoPCMA(0)}, int(size))))
			remaining -= size
		}
		c.stats.ConcealedSamples += gap
	} else if source && gap > 0 {
		c.stats.UnconcealedSamples += gap
	}
	out = append(out, packet(ts, pkt.Payload))
	return out, gap, nil
}
