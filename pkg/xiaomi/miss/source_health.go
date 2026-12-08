package miss

import (
	"encoding/json"
	"sync"
	"time"

	"github.com/AlexxIT/go2rtc/pkg/core"
	"github.com/AlexxIT/go2rtc/pkg/xiaomi/miss/cs2"
)

// Source progress is distinct from decoder/render/presentation progress. Only
// increasing source PTS refreshes this clock; audio, bytes, repeated timestamps
// and reordered old frames cannot turn a stale source healthy.
type anyConnection struct{ *core.Connection }

type videoProgress struct {
	mu         sync.Mutex
	seen       bool
	pts        uint64
	advancedAt time.Time
	resetCount int
	resetPTS   uint64
}

func (v *videoProgress) observe(pts uint64, at time.Time) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.seen {
		v.seen = true
		v.pts = pts
		return false
	}
	if pts > v.pts {
		v.pts = pts
		v.advancedAt = at
		v.resetCount = 0
		return true
	}
	if pts == v.pts {
		return false
	}
	// A single backward timestamp is reordered/stale; require 3 consecutive
	// strictly-increasing frames before accepting a camera clock reset.
	if v.resetCount == 0 || pts <= v.resetPTS {
		v.resetCount = 1
		v.resetPTS = pts
		return false
	}
	v.resetCount++
	v.resetPTS = pts
	if v.resetCount >= 3 {
		v.pts = pts
		v.advancedAt = at
		v.resetCount = 0
		return true
	}
	return false
}

func (v *videoProgress) age(at time.Time) (int64, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.advancedAt.IsZero() {
		return 0, false
	}
	return at.Sub(v.advancedAt).Milliseconds(), true
}

// The original camera clock is diagnostic evidence, not proven UTC. Preserve
// its receive time separately so a consumer cannot call the difference latency
// without first checking the model clock and synchronisation.
type sourceTimestampEvidence struct {
	CameraPTS   uint64 `json:"camera_timestamp_ms"`
	ReceivedUTC int64  `json:"received_utc_ms"`
	Basis       string `json:"basis"`
}

func (v *videoProgress) timestampEvidence() *sourceTimestampEvidence {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.advancedAt.IsZero() {
		return nil
	}
	return &sourceTimestampEvidence{v.pts, v.advancedAt.UnixMilli(), "camera_clock_unverified"}
}

func (p *Producer) MarshalJSON() ([]byte, error) {
	age, known := p.video.age(time.Now())
	var agePtr *int64
	if known {
		agePtr = &age
	}
	var transport *cs2.TransportStats
	if p.client != nil {
		if reporter, ok := p.client.Conn.(interface{ TransportStats() cs2.TransportStats }); ok {
			snapshot := reporter.TransportStats()
			transport = &snapshot
		}
	}
	// Protocol and RemoteAddr report the actual transport/socket endpoint.
	// An IP address alone does not classify public-direct versus relay.
	return json.Marshal(struct {
		anyConnection
		TransportStats  *cs2.TransportStats      `json:"transport_stats,omitempty"`
		AudioTiming     audioClockStats          `json:"audio_timing"`
		SourceTimestamp *sourceTimestampEvidence `json:"source_timestamp,omitempty"`
		SourceHealth    struct {
			VideoFresh        bool   `json:"video_fresh"`
			VideoAgeMs        *int64 `json:"video_age_ms"`
			Basis             string `json:"basis"`
			Presentation      string `json:"presentation"`
			Route             string `json:"route"`
			RecoveryTimeoutMS int64  `json:"recovery_timeout_ms"`
		} `json:"source_health"`
	}{anyConnection: anyConnection{&p.Connection}, TransportStats: transport, AudioTiming: p.audioClock.snapshot(), SourceTimestamp: p.video.timestampEvidence(), SourceHealth: struct {
		VideoFresh        bool   `json:"video_fresh"`
		VideoAgeMs        *int64 `json:"video_age_ms"`
		Basis             string `json:"basis"`
		Presentation      string `json:"presentation"`
		Route             string `json:"route"`
		RecoveryTimeoutMS int64  `json:"recovery_timeout_ms"`
	}{known && age >= 0 && age < videoStall.Milliseconds() && transportHealthy(transport), agePtr, "advancing_source_pts", "unmeasured", "unclassified", sourceRecoveryTimeout.Milliseconds()}})
}

// Keep a recoverable silent interval distinct from freshness. Both the
// periodic watchdog and the packet loop use this decision, so audio cannot
// conceal a video stall and a packet arriving after expiry cannot extend it.
func (p *Producer) sourceStallReason(opened, mediaAt, now time.Time) string {
	age, known := p.video.age(now)
	if (known && age > sourceRecoveryTimeout.Milliseconds()) || (!known && now.Sub(opened) > sourceRecoveryTimeout) {
		return "source_video_stale"
	}
	if now.Sub(mediaAt) > sourceRecoveryTimeout {
		return "source_media_stale"
	}
	return ""
}

func transportHealthy(snapshot *cs2.TransportStats) bool {
	return snapshot == nil || snapshot.LastError == "" && (snapshot.Channels[2] == nil || !snapshot.Channels[2].Closed)
}

// Preserve the source-side transition before a reconnect discards its counters.
// This deliberately excludes Connection.URL and authentication/session keys.
func (p *Producer) sourceExitEvidence(reason string, mediaAt, now time.Time) string {
	videoAge, known := p.video.age(now)
	var age *int64
	if known {
		age = &videoAge
	}
	var transport *cs2.TransportStats
	if p.client != nil {
		if reporter, ok := p.client.Conn.(interface{ TransportStats() cs2.TransportStats }); ok {
			snapshot := reporter.TransportStats()
			transport = &snapshot
		}
	}
	raw, _ := json.Marshal(struct {
		Reason            string                   `json:"reason"`
		RecoveryTimeoutMS int64                    `json:"recovery_timeout_ms"`
		VideoAgeMS        *int64                   `json:"video_age_ms"`
		MediaAgeMS        int64                    `json:"media_age_ms"`
		Transport         *cs2.TransportStats      `json:"transport,omitempty"`
		Presentation      string                   `json:"presentation"`
		AudioTiming       audioClockStats          `json:"audio_timing"`
		SourceTimestamp   *sourceTimestampEvidence `json:"source_timestamp,omitempty"`
	}{reason, sourceRecoveryTimeout.Milliseconds(), age, now.Sub(mediaAt).Milliseconds(), transport, "unmeasured", p.audioClock.snapshot(), p.video.timestampEvidence()})
	return string(raw)
}
