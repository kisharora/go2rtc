package rtsp

import (
	"sync"
	"time"

	"github.com/AlexxIT/go2rtc/pkg/aac"
	"github.com/AlexxIT/go2rtc/pkg/core"
	"github.com/AlexxIT/go2rtc/pkg/h264"
	"github.com/AlexxIT/go2rtc/pkg/h265"
	"github.com/AlexxIT/go2rtc/pkg/mjpeg"
	"github.com/AlexxIT/go2rtc/pkg/pcm"
	"github.com/pion/rtp"
)

func (c *Conn) addPlayFlusher(fn func()) {
	c.playMu.Lock()
	c.playFlushers = append(c.playFlushers, fn)
	c.playMu.Unlock()
}

func (c *Conn) flushOnPlay() {
	c.playMu.Lock()
	flushers := append(([]func())(nil), c.playFlushers...)
	c.playFlushers = nil
	c.playMu.Unlock()
	for _, fn := range flushers {
		fn()
	}
}

func cloneRTPPacket(pkt *rtp.Packet) *rtp.Packet {
	payload := append([]byte(nil), pkt.Payload...)
	return &rtp.Packet{
		Header:  pkt.Header,
		Payload: payload,
	}
}

func videoPacketRole(codec *core.Codec, pkt *rtp.Packet) (paramOnly, hasIDR bool) {
	if codec == nil || pkt == nil || len(pkt.Payload) == 0 {
		return false, false
	}
	if !codec.IsRTP() {
		switch codec.Name {
		case core.CodecH264:
			if len(pkt.Payload) < 5 {
				return false, false
			}
			if h264.IsKeyframe(pkt.Payload) {
				return false, true
			}
			t := h264.NALUType(pkt.Payload)
			return t == h264.NALUTypeSPS || t == h264.NALUTypePPS, false
		case core.CodecH265:
			if len(pkt.Payload) < 5 {
				return false, false
			}
			if h265.IsKeyframe(pkt.Payload) {
				return false, true
			}
			t := h265.NALUType(pkt.Payload)
			return t == h265.NALUTypeVPS || t == h265.NALUTypeSPS || t == h265.NALUTypePPS, false
		default:
			return false, true
		}
	}
	p := pkt.Payload
	switch codec.Name {
	case core.CodecH264:
		nalType := p[0] & 0x1F
		switch nalType {
		case h264.NALUTypeIFrame:
			return false, true
		case h264.NALUTypeSPS, h264.NALUTypePPS:
			return true, false
		case 28: // FU-A
			return false, len(p) >= 2 && (p[1]&0x80) != 0 && (p[1]&0x1F) == h264.NALUTypeIFrame
		case 24: // STAP-A
			sawParam := false
			for off := 1; off+2 <= len(p); {
				sz := int(p[off])<<8 | int(p[off+1])
				off += 2
				if sz == 0 || off+sz > len(p) {
					break
				}
				switch p[off] & 0x1F {
				case h264.NALUTypeIFrame:
					return false, true
				case h264.NALUTypeSPS, h264.NALUTypePPS:
					sawParam = true
				}
				off += sz
			}
			return sawParam, false
		}
		return false, false
	case core.CodecH265:
		if len(p) < 2 {
			return false, false
		}
		nalType := (p[0] >> 1) & 0x3F
		switch nalType {
		case h265.NALUTypeIFrame, h265.NALUTypeIFrame2, h265.NALUTypeIFrame3:
			return false, true
		case h265.NALUTypeVPS, h265.NALUTypeSPS, h265.NALUTypePPS:
			return true, false
		case h265.NALUTypeFU:
			return false, len(p) >= 3 && (p[2]&0x80) != 0 && func(t byte) bool {
				return t == h265.NALUTypeIFrame || t == h265.NALUTypeIFrame2 || t == h265.NALUTypeIFrame3
			}(p[2]&0x3F)
		case 48: // AP
			sawParam := false
			for off := 2; off+2 <= len(p); {
				sz := int(p[off])<<8 | int(p[off+1])
				off += 2
				if sz < 2 || off+sz > len(p) {
					break
				}
				switch (p[off] >> 1) & 0x3F {
				case h265.NALUTypeIFrame, h265.NALUTypeIFrame2, h265.NALUTypeIFrame3:
					return false, true
				case h265.NALUTypeVPS, h265.NALUTypeSPS, h265.NALUTypePPS:
					sawParam = true
				}
				off += sz
			}
			return sawParam, false
		}
		return false, false
	default:
		return false, true
	}
}

// isVideoKeyframePacket checks whether an AVCC or RTP packet begins a random-access
// video keyframe or carries preceding parameter sets needed to decode it cleanly.
func isVideoKeyframePacket(codec *core.Codec, pkt *rtp.Packet) bool {
	paramOnly, hasIDR := videoPacketRole(codec, pkt)
	return paramOnly || hasIDR
}

func (c *Conn) GetMedias() []*core.Media {
	//core.Assert(c.Medias != nil)
	return c.Medias
}

func (c *Conn) AddTrack(media *core.Media, codec *core.Codec, track *core.Receiver) (err error) {
	var channel byte

	switch c.mode {
	case core.ModeActiveProducer: // backchannel
		c.stateMu.Lock()
		defer c.stateMu.Unlock()

		if c.state == StatePlay {
			if err = c.Reconnect(); err != nil {
				return
			}
		}

		if channel, err = c.SetupMedia(media); err != nil {
			return
		}

		c.state = StateSetup

	case core.ModePassiveConsumer:
		channel = byte(len(c.Senders)) * 2

		// for consumer is better to use original track codec
		codec = track.Codec.Clone()
		// generate new payload type, starting from 96
		codec.PayloadType = byte(96 + len(c.Senders))

	default:
		panic(core.Caller())
	}

	// save original codec to sender (can have Codec.Name = ANY)
	sender := core.NewSender(media, codec)
	if c.mode == core.ModePassiveConsumer && track.Codec.IsVideo() {
		srcCodec := track.Codec
		sender.IsKeyframe = func(pkt *core.Packet) bool {
			return isVideoKeyframePacket(srcCodec, pkt)
		}
	}
	// important to send original codec for valid IsRTP check
	sender.Handler = c.packetWriter(track.Codec, channel, codec.PayloadType)

	if c.mode == core.ModeActiveProducer && track.Codec.Name == core.CodecPCMA {
		// Fix Reolink Doorbell https://github.com/AlexxIT/go2rtc/issues/331
		sender.Handler = pcm.RepackG711(true, sender.Handler)
	}

	sender.HandleRTP(track)

	c.Senders = append(c.Senders, sender)
	return nil
}

const (
	startVideoBuf   = 32 * 1024   // 32KB
	startAudioBuf   = 2 * 1024    // 2KB
	maxBuf          = 1024 * 1024 // 1MB
	rtpHdr          = 12          // basic RTP header size
	intHdr          = 4           // interleaved header size
	maxPrePlayGop   = 2048
	maxPrePlayBytes = 2 << 20 // 2MB
	maxGopAge       = 1200 * time.Millisecond
)

func (c *Conn) packetWriter(codec *core.Codec, channel, payloadType uint8) core.HandlerFunc {
	var buf []byte
	var n int

	video := codec.IsVideo()
	if video {
		buf = make([]byte, startVideoBuf)
	} else {
		buf = make([]byte, startAudioBuf)
	}

	flushBuf := func() {
		//log.Printf("[rtsp] channel:%2d write_size:%6d buffer_size:%6d", channel, n, len(buf))
		if n == 0 {
			return
		}
		c.writeMu.Lock()
		err := c.writeInterleavedData(buf[:n])
		if err == nil {
			c.Send += n
		}
		c.writeMu.Unlock()
		if err != nil {
			c.closed.Store(true)
			c.stateMu.Lock()
			c.state = StateNone
			c.stateMu.Unlock()
			if c.conn != nil {
				_ = c.conn.Close()
			}
		}
		n = 0
	}

	handlerFunc := func(packet *rtp.Packet) {
		if c.closed.Load() {
			return
		}
		if c.mode == core.ModeActiveProducer {
			c.stateMu.Lock()
			st := c.state
			ok := c.playOK
			c.stateMu.Unlock()
			if st == StateNone {
				return
			}
			_ = ok
		} else if !c.playReady.Load() {
			return
		} else if !video && c.waitVideoKeyframe.Load() && !c.videoReady.Load() {
			return
		}

		clone := rtp.Packet{
			Header: rtp.Header{
				Version:        2,
				Marker:         packet.Marker,
				PayloadType:    payloadType,
				SequenceNumber: packet.SequenceNumber,
				Timestamp:      packet.Timestamp,
				SSRC:           packet.SSRC,
			},
			Payload: packet.Payload,
		}

		if !video {
			packet.Marker = true // better to have marker on all audio packets
			clone.Marker = true
		}

		size := rtpHdr + len(packet.Payload)

		if l := len(buf); n+intHdr+size > l {
			if l < maxBuf {
				buf = append(buf, make([]byte, l)...) // double buffer size
			} else {
				flushBuf()
			}
		}

		//log.Printf("[RTP] codec: %s, size: %6d, ts: %10d, pt: %2d, ssrc: %d, seq: %d, mark: %v", codec.Name, len(packet.Payload), packet.Timestamp, packet.PayloadType, packet.SSRC, packet.SequenceNumber, packet.Marker)

		chunk := buf[n:]
		_ = chunk[4] // bounds
		chunk[0] = '$'
		chunk[1] = channel
		chunk[2] = byte(size >> 8)
		chunk[3] = byte(size)

		if _, err := clone.MarshalTo(chunk[4:]); err != nil {
			return
		}

		n += 4 + size

		ready := c.playReady.Load()
		if !ready && c.mode == core.ModeActiveProducer {
			c.stateMu.Lock()
			ready = c.playOK
			c.stateMu.Unlock()
		}
		if !packet.Marker || !ready {
			// collect continious video packets to buffer
			// or wait OK for PLAY command for backchannel
			//log.Printf("[rtsp] collecting buffer ok=%t", c.playOK)
			return
		}

		flushBuf()
	}

	if !codec.IsRTP() {
		switch codec.Name {
		case core.CodecH264:
			handlerFunc = h264.RTPPay(c.PacketSize, handlerFunc)
		case core.CodecH265:
			handlerFunc = h265.RTPPay(c.PacketSize, handlerFunc)
		case core.CodecAAC:
			handlerFunc = aac.RTPPay(handlerFunc)
		case core.CodecJPEG:
			handlerFunc = mjpeg.RTPPay(handlerFunc)
		}
	} else if codec.Name == core.CodecPCML {
		handlerFunc = pcm.LittleToBig(handlerFunc)
	} else if c.PacketSize != 0 {
		switch codec.Name {
		case core.CodecH264:
			handlerFunc = h264.RTPPay(c.PacketSize, handlerFunc)
			handlerFunc = h264.RTPDepay(codec, handlerFunc)
		case core.CodecH265:
			handlerFunc = h265.RTPPay(c.PacketSize, handlerFunc)
			handlerFunc = h265.RTPDepay(codec, handlerFunc)
		}
	}

	if c.mode == core.ModePassiveConsumer && video {
		var mu sync.Mutex
		var pendingParams []*rtp.Packet
		var pendingParamTS uint32
		var pendingParamAt time.Time
		var pendingGop []*rtp.Packet
		var pendingBytes int
		var pendingOverflow bool
		var pendingOverflowTS uint32
		var pendingKeyAt time.Time
		var pendingKeyTS uint32
		var releasedKeyframe bool
		emit := handlerFunc

		recordParam := func(packet *rtp.Packet) {
			if len(pendingParams) == 0 || packet.Timestamp != pendingParamTS {
				pendingParams = []*rtp.Packet{cloneRTPPacket(packet)}
				pendingParamTS = packet.Timestamp
				pendingParamAt = time.Now()
				return
			}
			if len(pendingParams) < 6 {
				pendingParams = append(pendingParams, cloneRTPPacket(packet))
				pendingParamAt = time.Now()
			}
		}

		matchingParams := func(ts uint32) []*rtp.Packet {
			if len(pendingParams) == 0 {
				return nil
			}
			if pendingParamTS != ts && time.Since(pendingParamAt) > 100*time.Millisecond {
				return nil
			}
			out := pendingParams
			pendingParams = nil
			return out
		}

		clearPending := func() {
			pendingGop = nil
			pendingBytes = 0
		}

		appendPending := func(packet *rtp.Packet) bool {
			if len(pendingGop) >= maxPrePlayGop || pendingBytes+len(packet.Payload) > maxPrePlayBytes {
				clearPending()
				return false
			}
			pendingGop = append(pendingGop, cloneRTPPacket(packet))
			pendingBytes += len(packet.Payload)
			return true
		}

		flushPending := func() {
			mu.Lock()
			defer mu.Unlock()
			if c.closed.Load() || !c.playReady.Load() || releasedKeyframe {
				return
			}
			if !pendingOverflow && len(pendingGop) > 0 && time.Since(pendingKeyAt) <= maxGopAge {
				for _, f := range pendingGop {
					emit(f)
				}
				releasedKeyframe = true
				c.videoReady.Store(true)
			}
			clearPending()
			pendingParams = nil
			pendingOverflow = false
		}
		c.addPlayFlusher(flushPending)

		return func(packet *rtp.Packet) {
			if c.closed.Load() {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if c.closed.Load() {
				return
			}
			paramOnly, hasIDR := videoPacketRole(codec, packet)
			if paramOnly {
				if !releasedKeyframe {
					recordParam(packet)
					return
				}
				emit(packet)
				return
			}
			if !c.playReady.Load() {
				if hasIDR {
					if len(pendingGop) > 0 && pendingKeyTS == packet.Timestamp && !pendingOverflow {
						if !appendPending(packet) {
							pendingOverflow = true
							pendingOverflowTS = packet.Timestamp
						}
					} else if !pendingOverflow || packet.Timestamp != pendingOverflowTS {
						params := matchingParams(packet.Timestamp)
						pendingGop = params
						pendingBytes = 0
						for _, p := range params {
							pendingBytes += len(p.Payload)
						}
						pendingOverflow = false
						pendingKeyTS = packet.Timestamp
						pendingKeyAt = time.Now()
						if !appendPending(packet) {
							pendingOverflow = true
							pendingOverflowTS = packet.Timestamp
						}
					}
				} else if len(pendingGop) > 0 && !pendingOverflow {
					if !appendPending(packet) {
						pendingOverflow = true
						pendingOverflowTS = pendingKeyTS
					}
				}
				return
			}
			if !releasedKeyframe {
				if !pendingOverflow && len(pendingGop) > 0 && time.Since(pendingKeyAt) <= maxGopAge {
					for _, f := range pendingGop {
						emit(f)
					}
					clearPending()
					pendingOverflow = false
					releasedKeyframe = true
					c.videoReady.Store(true)
				} else if hasIDR {
					clearPending()
					pendingOverflow = false
					for _, p := range matchingParams(packet.Timestamp) {
						emit(p)
					}
					releasedKeyframe = true
					c.videoReady.Store(true)
				} else {
					clearPending()
					return
				}
			}
			emit(packet)
		}
	}

	return handlerFunc
}

func (c *Conn) writeInterleavedData(data []byte) error {
	if c.Transport != "udp" {
		_ = c.conn.SetWriteDeadline(time.Now().Add(Timeout))
		_, err := c.conn.Write(data)
		return err
	}

	for len(data) >= 4 && data[0] == '$' {
		channel := data[1]
		size := uint16(data[2])<<8 | uint16(data[3])
		rtpData := data[4 : 4+size]

		if _, err := c.WriteToUDP(rtpData, channel); err != nil {
			return err
		}

		data = data[4+size:]
	}

	return nil
}
