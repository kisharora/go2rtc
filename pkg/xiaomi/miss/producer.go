package miss

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"sync/atomic"
	"time"

	"github.com/AlexxIT/go2rtc/pkg/core"
	"github.com/AlexxIT/go2rtc/pkg/h264"
	"github.com/AlexxIT/go2rtc/pkg/h264/annexb"
	"github.com/AlexxIT/go2rtc/pkg/h265"
	"github.com/pion/rtp"
)

type Producer struct {
	core.Connection
	client *Client
	// did/subtype for log lines, and when the session opened.
	tag    string
	opened time.Time
	// Packets probe() read from the first keyframe on, sent before live ones.
	pending         []*Packet
	video           videoProgress
	stopping        atomic.Bool
	sourceAudioPTS  bool
	audioGapSilence bool
	audioClock      audioRTPClock
}

// Freshness and recovery are different: a recovering peer is still unhealthy.
const videoStall = 6 * time.Second

// The exclusive Xiaomi Home reference kept one peer through a 9.420s video
// arrival gap. Closing at 6s (or 8s without media) interrupted that recovery.
// Match the existing socket and Android recovery budget; keep it bounded.
const sourceRecoveryTimeout = 12 * time.Second

func sessionTag(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "?"
	}
	q := u.Query()
	sub := q.Get("subtype")
	if sub == "" {
		sub = "auto"
	}
	return "did=" + q.Get("did") + " sub=" + sub
}

func slog(tag, msg string) {
	fmt.Printf("%s miss session %s %s\n", time.Now().Format("15:04:05.000"), tag, msg)
}

func Dial(rawURL string) (core.Producer, error) {
	start := time.Now()
	tag := sessionTag(rawURL)
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	// Audio follows the camera's own clock by default: Billing advances its
	// timestamps 80-160ms while sending 40ms of samples, and counting samples
	// made players run ahead of live and underrun. Missing samples become
	// bounded silence. audio_clock=samples / audio_gap=none restore the old way.
	audioClockMode := parsed.Query().Get("audio_clock")
	if audioClockMode == "" {
		audioClockMode = "source"
	}
	if audioClockMode != "samples" && audioClockMode != "source" {
		return nil, fmt.Errorf("miss: audio_clock must be samples or source")
	}
	audioGapMode := parsed.Query().Get("audio_gap")
	if audioGapMode == "" && audioClockMode == "source" {
		audioGapMode = "silence"
	}
	if audioGapMode == "none" {
		audioGapMode = ""
	}
	if audioGapMode != "" && audioGapMode != "silence" {
		return nil, fmt.Errorf("miss: audio_gap must be silence or none")
	}
	if audioGapMode != "" && audioClockMode != "source" {
		return nil, fmt.Errorf("miss: audio_gap requires audio_clock=source")
	}
	client, err := NewClient(rawURL)
	if err != nil {
		slog(tag, fmt.Sprintf("connect failed after %dms: %v", time.Since(start).Milliseconds(), err))
		return nil, err
	}

	u, _ := url.Parse(rawURL)
	query := u.Query()

	// subtype=upgrade: one session that opens at 360p (the camera answers
	// in ~1 s) and switches itself to HD once the stream is set up, so the
	// viewer gets a picture at once and HD in the same stream, like Xiaomi
	// Home. HD opened directly takes 4-8 s before the first picture.
	sub := query.Get("subtype")
	upgrade := sub == "upgrade"
	if upgrade {
		sub = "sd"
	}
	connected := time.Since(start).Milliseconds()
	err = client.StartMedia(query.Get("channel"), sub, query.Get("audio"))
	if err != nil {
		slog(tag, fmt.Sprintf("start media failed: %v", err))
		_ = client.Close()
		return nil, err
	}
	started := time.Since(start).Milliseconds()

	medias, pending, err := probe(client, query.Get("audio") != "0", tag, start)
	if err != nil {
		slog(tag, fmt.Sprintf("probe failed after %dms: %v", time.Since(start).Milliseconds(), err))
		_ = client.Close()
		return nil, err
	}
	if upgrade {
		if err := client.StartMedia(query.Get("channel"), "hd", query.Get("audio")); err != nil {
			slog(tag, fmt.Sprintf("upgrade to hd failed: %v", err))
		} else {
			slog(tag, fmt.Sprintf("upgrade to hd after %dms", time.Since(start).Milliseconds()))
		}
	}
	if client.Local.Attempted {
		slog(tag, fmt.Sprintf("local-first outcome=%s elapsed_ms=%d", client.Local.Outcome, client.Local.ElapsedMs))
	}
	slog(tag, fmt.Sprintf("open in %dms via %s (transport %dms, login %dms, connected %dms, media started %dms)",
		time.Since(start).Milliseconds(), client.Protocol(), client.DialMs, client.LoginMs, connected, started))

	return &Producer{
		Connection: core.Connection{
			ID:         core.NewID(),
			FormatName: "xiaomi/miss",
			Protocol:   client.Protocol(),
			RemoteAddr: client.RemoteAddr().String(),
			UserAgent:  client.Version(),
			Medias:     medias,
			Transport:  client,
		},
		client:          client,
		pending:         pending,
		tag:             tag,
		opened:          time.Now(),
		sourceAudioPTS:  audioClockMode == "source",
		audioGapSilence: audioGapMode == "silence",
	}, nil
}

const (
	probeAudioGrace      = 1200 * time.Millisecond
	probeMaxPending      = gopMax
	probeMaxPendingBytes = 4 << 20
)

func probe(client *Client, audio bool, tag string, start time.Time) ([]*core.Media, []*Packet, error) {
	overallDeadline := time.Now().Add(15 * time.Second)
	_ = client.SetDeadline(overallDeadline)

	var vcodec, acodec *core.Codec
	var pending []*Packet
	var pendingSince, audioDeadline time.Time
	var pendingBytes int
	var seenAny, seenVideo bool

	for {
		pkt, err := client.ReadPacket()
		if err != nil {
			var netErr net.Error
			if vcodec != nil && audio && !audioDeadline.IsZero() && errors.As(err, &netErr) && netErr.Timeout() {
				slog(tag, fmt.Sprintf("probe continuing video-only after %dms without audio", probeAudioGrace.Milliseconds()))
				break
			}
			if vcodec != nil {
				err = fmt.Errorf("no audio: %w", err)
			} else if acodec != nil {
				err = fmt.Errorf("no video: %w", err)
			}
			return nil, nil, fmt.Errorf("xiaomi: probe: %w", err)
		}

		if !seenAny {
			seenAny = true
			slog(tag, fmt.Sprintf("first packet at %dms", time.Since(start).Milliseconds()))
		}
		if !seenVideo && (pkt.CodecID == codecH264 || pkt.CodecID == codecH265) {
			seenVideo = true
			slog(tag, fmt.Sprintf("first video at %dms", time.Since(start).Milliseconds()))
		}
		keyframe := false
		switch pkt.CodecID {
		case codecH264:
			buf := annexb.EncodeToAVCC(pkt.Payload)
			keyframe = h264.IsKeyframe(buf)
			if vcodec == nil && h264.NALUType(buf) == h264.NALUTypeSPS {
				vcodec = h264.AVCCToCodec(buf)
			}
		case codecH265:
			buf := annexb.EncodeToAVCC(pkt.Payload)
			keyframe = h265.IsKeyframe(buf)
			if vcodec == nil && h265.NALUType(buf) == h265.NALUTypeVPS {
				vcodec = h265.AVCCToCodec(buf)
			}
		case codecPCMA:
			if acodec == nil {
				acodec = &core.Codec{Name: core.CodecPCMA, ClockRate: pkt.SampleRate()}
			}
		case codecOPUS:
			if acodec == nil {
				acodec = &core.Codec{Name: core.CodecOpus, ClockRate: 48000, Channels: 2}
			}
		}

		if vcodec != nil {
			if pending == nil {
				pendingSince = time.Now()
				slog(tag, fmt.Sprintf("keyframe at %dms", time.Since(start).Milliseconds()))
			}
			if audio && acodec == nil && audioDeadline.IsZero() {
				audioDeadline = time.Now().Add(probeAudioGrace)
				if audioDeadline.After(overallDeadline) {
					audioDeadline = overallDeadline
				}
				_ = client.SetDeadline(audioDeadline)
			}
			if keyframe && (len(pending) >= probeMaxPending || pendingBytes+len(pkt.Payload) > probeMaxPendingBytes) {
				clear(pending)
				pending = pending[:0]
				pendingBytes = 0
				pendingSince = time.Now()
			}
			if len(pending) < probeMaxPending && pendingBytes+len(pkt.Payload) <= probeMaxPendingBytes {
				pending = append(pending, pkt)
				pendingBytes += len(pkt.Payload)
			}
		}
		if vcodec != nil && (!audio || acodec != nil || (!audioDeadline.IsZero() && !time.Now().Before(audioDeadline))) {
			break
		}
	}

	_ = client.SetDeadline(time.Time{})

	medias := []*core.Media{
		{
			Kind:      core.KindVideo,
			Direction: core.DirectionRecvonly,
			Codecs:    []*core.Codec{vcodec},
		},
	}

	if acodec != nil {
		medias = append(medias, &core.Media{
			Kind:      core.KindAudio,
			Direction: core.DirectionRecvonly,
			Codecs:    []*core.Codec{acodec},
		})

		medias = append(medias, &core.Media{
			Kind:      core.KindAudio,
			Direction: core.DirectionSendonly,
			Codecs:    []*core.Codec{acodec.Clone()},
		})
	}

	// Without its keyframe the viewer waits for the camera's next one (3-6 s).
	// Players that keep to the live edge (a low-latency player drains it fast) lose
	// nothing; a keyframe older than 3 s is dropped all the same.
	if time.Since(pendingSince) > 1500*time.Millisecond {
		pending = nil
	}
	return medias, pending, nil
}

const timestamp40ms = 48000 * 0.040

func (p *Producer) Start() (err error) {
	// Release this camera session before streams.reconnect dials a replacement,
	// including video-only stalls where the UDP reader itself is still alive.
	defer func() { _ = p.client.Close() }()
	var audioTS uint32
	videoOpened := time.Now()
	// mediaWatch: the read deadline sits on the UDP socket, and CS2 keepalive
	// packets keep refreshing it. Billing stopped sending media but kept
	// answering keepalives; ReadPacket then waited forever and every viewer
	// hung. Bound recovery independently of the shorter freshness threshold.
	var lastPkt atomic.Int64
	lastPkt.Store(time.Now().UnixNano())
	var exitReason atomic.Value
	exitReason.Store("media_read_ended")
	done := make(chan struct{})
	defer close(done)
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				if reason := p.sourceStallReason(videoOpened, time.Unix(0, lastPkt.Load()), time.Now()); reason != "" {
					exitReason.Store(reason)
					slog(p.tag, fmt.Sprintf("%s recovery_budget_ms=%d: closing", reason, sourceRecoveryTimeout.Milliseconds()))
					_ = p.client.Close()
					return
				}
			}
		}
	}()
	defer func() {
		reason := exitReason.Load().(string)
		if reason == "media_read_ended" && p.stopping.Load() {
			reason = "owner_stop"
		}
		slog(p.tag, "source_exit "+p.sourceExitEvidence(reason, time.Unix(0, lastPkt.Load()), time.Now()))
		slog(p.tag, fmt.Sprintf("ended after %s, %d KB: %v",
			time.Since(p.opened).Round(time.Second), p.Recv/1024, err))
	}()

	pending := p.pending
	p.pending = nil
	var gop gopCache
	for {
		var pkt *Packet
		if len(pending) > 0 {
			pkt, pending = pending[0], pending[1:]
		} else {
			// 12 s: a Wi-Fi or shop-line hiccup (2-10 s, 10-01) keeps this
			// session; the camera resumes on it when the network returns
			// (pings every second hold the NAT mapping). At 5 s every hiccup
			// cost a full reconnect of 8-14 s on top.
			_ = p.client.SetDeadline(time.Now().Add(sourceRecoveryTimeout))
			pkt, err = p.client.ReadPacket()
			if err != nil {
				return err
			}
		}
		now := time.Now()
		if reason := p.sourceStallReason(videoOpened, time.Unix(0, lastPkt.Load()), now); reason != "" {
			exitReason.Store(reason)
			return fmt.Errorf("miss: %s exceeded %s recovery budget", reason, sourceRecoveryTimeout)
		}
		lastPkt.Store(now.UnixNano())
		if pkt.CodecID == codecH264 || pkt.CodecID == codecH265 {
			p.video.observe(pkt.Timestamp, now)
		}

		p.Recv += len(pkt.Payload)

		// TODO: rewrite this
		var name string
		var pkt2 *core.Packet

		switch pkt.CodecID {
		case codecH264, codecH265:
			pkt2 = &core.Packet{
				Header: rtp.Header{
					SequenceNumber: uint16(pkt.Sequence),
					Timestamp:      TimeToRTP(pkt.Timestamp, 90000),
				},
				Payload: annexb.EncodeToAVCC(pkt.Payload),
			}
			if pkt.CodecID == codecH264 {
				name = core.CodecH264
			} else {
				name = core.CodecH265
			}
		case codecPCMA:
			var audioRecv *core.Receiver
			for _, recv := range p.Receivers {
				if recv.Codec.Name == core.CodecPCMA {
					audioRecv = recv
					break
				}
			}
			// Do not let unused audio frames or camera audio clock glitches
			// tear down active video-only viewers.
			if audioRecv == nil || len(audioRecv.Node.Childs()) == 0 {
				continue
			}
			packets, gap, clockErr := p.audioClock.pcmaPackets(pkt, p.sourceAudioPTS, p.audioGapSilence)
			if clockErr != nil {
				exitReason.Store("source_audio_clock_discontinuity")
				return clockErr
			}
			if len(packets) == 0 {
				state := p.audioClock.snapshot()
				if state.DroppedOverlapPackets <= 8 || state.DroppedOverlapPackets%50 == 0 {
					slog(p.tag, fmt.Sprintf("audio_overlap_packet_dropped frame=%d total=%d video_continues=true", pkt.Sequence, state.DroppedOverlapPackets))
				}
				continue
			}
			if gap > 0 {
				state := p.audioClock.snapshot()
				if state.Gaps <= 8 || state.Gaps%50 == 0 {
					slog(p.tag, fmt.Sprintf("audio_source_gap frame=%d samples=%d rate=%d total_gaps=%d missing_samples=%d concealed_samples=%d",
						pkt.Sequence, gap, pkt.SampleRate(), state.Gaps, state.MissingSamples, state.ConcealedSamples))
				}
			}
			for _, audioPacket := range packets {
				audioRecv.WriteRTP(audioPacket)
			}
			continue
		case codecOPUS:
			name = core.CodecOpus
			pkt2 = &core.Packet{
				Header: rtp.Header{
					Version:        2,
					Marker:         true,
					SequenceNumber: uint16(pkt.Sequence),
					Timestamp:      audioTS,
				},
				Payload: pkt.Payload,
			}
			// known cameras sends packets with 40ms long
			audioTS += timestamp40ms
		}

		for _, recv := range p.Receivers {
			if recv.Codec.Name == name {
				switch name {
				case core.CodecH264:
					keyframe := h264.IsKeyframe(pkt2.Payload)
					if keyframe {
						refreshVideoCodecParams(recv.Codec, name, pkt2.Payload)
					}
					gop.write(recv, pkt2, keyframe)
				case core.CodecH265:
					keyframe := h265.IsKeyframe(pkt2.Payload)
					if keyframe {
						refreshVideoCodecParams(recv.Codec, name, pkt2.Payload)
					}
					gop.write(recv, pkt2, keyframe)
				default:
					recv.WriteRTP(pkt2)
				}
				break
			}
		}
	}
}

// gopCache gives a viewer joining a running stream the frames since the
// last keyframe at once. Without it the viewer's decoder waits for the
// camera's next keyframe (every 6 s on HD, 3-5 s on 360p) and then starts
// that far behind. Xiaomi Home opens its own camera session, which starts
// on a keyframe; viewers sharing a session need the cache. The replayed
// frames keep their times: the player plays them out fast to live.
type gopCache struct {
	anchored bool
	frames   []*core.Packet
	keyAt    time.Time
	overflow bool
	seen     map[*core.Node]bool
}

// gopMax holds 6 s of 25 fps with room; a longer interval replays nothing
// rather than an incomplete run of frames.
const (
	gopMax          = 400
	gopMaxReplayAge = 600 * time.Millisecond
)

func (g *gopCache) write(recv *core.Receiver, pkt *core.Packet, keyframe bool) {
	if keyframe {
		clear(g.frames)
		g.frames = g.frames[:0]
		g.anchored = true
		g.keyAt = time.Now()
		g.overflow = false
	}
	// Never pass non-keyframe P-frames until a keyframe has anchored gopCache.
	if !g.anchored {
		return
	}
	if !g.overflow {
		if len(g.frames) < gopMax {
			g.frames = append(g.frames, pkt)
		} else {
			clear(g.frames)
			g.frames = g.frames[:0]
			g.overflow = true
		}
	}
	freshReplay := !g.overflow && !keyframe && len(g.frames) > 1 && time.Since(g.keyAt) <= gopMaxReplayAge
	childs := recv.Node.Childs()
	seen := make(map[*core.Node]bool, len(childs))
	for _, c := range childs {
		if g.seen[c] {
			seen[c] = true
			continue
		}
		if keyframe {
			seen[c] = true
		} else if freshReplay {
			for _, f := range g.frames[:len(g.frames)-1] {
				c.Input(f)
			}
			seen[c] = true
		}
	}
	g.seen = seen
	recv.Bytes += len(pkt.Payload)
	recv.Packets++
	for _, c := range childs {
		if seen[c] {
			c.Input(pkt)
		}
	}
}

func (p *Producer) Stop() error {
	p.stopping.Store(true)
	// Xiaomi Home closes a CS2 session with F0; it does not send a separate
	// video-stop command. Some cameras apply that command to their encoder,
	// interrupting the HD session when a parallel SD preview is released.
	if p.client.Conn.Version() != "CS2" {
		_ = p.client.StopMedia()
	}
	return p.Connection.Stop()
}

// TimeToRTP convert time in milliseconds to RTP time
func TimeToRTP(timeMS, clockRate uint64) uint32 {
	return uint32(timeMS * clockRate / 1000)
}

func refreshVideoCodecParams(codec *core.Codec, name string, avcc []byte) {
	if codec == nil {
		return
	}
	var updated *core.Codec
	switch name {
	case core.CodecH264:
		if h264.NALUType(avcc) == h264.NALUTypeSPS {
			updated = h264.AVCCToCodec(avcc)
		}
	case core.CodecH265:
		if h265.NALUType(avcc) == h265.NALUTypeVPS {
			updated = h265.AVCCToCodec(avcc)
		}
	}
	if updated != nil && updated.FmtpLine != "" && updated.FmtpLine != codec.FmtpLine {
		codec.FmtpLine = updated.FmtpLine
	}
}

// SetQuality switches the running session's quality (hd, sd, auto). The
// picture continues; the new quality starts at the camera's next keyframe.
func (p *Producer) SetQuality(q string) error {
	slog(p.tag, "quality -> "+q)
	return p.client.StartMedia("", q, "1")
}

// Motor moves a pan/tilt camera one step: left, right, up, down.
func (p *Producer) Motor(dir string) error {
	slog(p.tag, "motor "+dir)
	return p.client.Motor(dir)
}
