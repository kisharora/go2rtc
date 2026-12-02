package miss

import (
	"encoding/json"
	"testing"
	"time"
)

func TestReferencePauseRemainsUnhealthyWithoutAbandoningPeer(t *testing.T) {
	// Exclusive Xiaomi Home reference: consecutive video frames were delivered
	// 9.419565s apart on one peer. Recovery must not certify fresh video.
	p := &Producer{}
	opened := time.Now().Add(-time.Second)
	advanced := opened.Add(100 * time.Millisecond)
	p.video.observe(100, opened)
	p.video.observe(200, advanced)
	for _, pause := range []time.Duration{6*time.Second + time.Millisecond, 8 * time.Second, 9419565 * time.Microsecond, 12 * time.Second} {
		if reason := p.sourceStallReason(opened, advanced, advanced.Add(pause)); reason != "" {
			t.Fatalf("abandoned recoverable peer at %s: %s", pause, reason)
		}
	}
	p.video.mu.Lock()
	p.video.advancedAt = time.Now().Add(-9 * time.Second)
	p.video.mu.Unlock()
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var value map[string]any
	if err = json.Unmarshal(raw, &value); err != nil {
		t.Fatal(err)
	}
	health := value["source_health"].(map[string]any)
	if health["video_fresh"] != false || health["recovery_timeout_ms"] != float64(12000) {
		t.Fatalf("recovery concealed stale video or its budget: %v", health)
	}
	p.video.observe(300, advanced.Add(9419565*time.Microsecond))
	if age, known := p.video.age(advanced.Add(9419565 * time.Microsecond)); !known || age != 0 {
		t.Fatalf("same peer failed to recover: age=%d known=%t", age, known)
	}
}

func TestRecoveryStillExpiresWithKeepalivesAudioOrRepeatedPTS(t *testing.T) {
	now := time.Unix(100, 0)
	for _, kind := range []string{"silence", "audio_only", "repeated_video_pts", "no_advancement"} {
		t.Run(kind, func(t *testing.T) {
			p := &Producer{}
			p.video.observe(100, now)
			advanced := now.Add(time.Millisecond)
			if kind != "no_advancement" {
				p.video.observe(200, advanced)
			}
			expired := advanced.Add(12*time.Second + time.Millisecond)
			mediaAt := advanced
			if kind == "audio_only" || kind == "repeated_video_pts" {
				mediaAt = expired
			}
			if kind == "repeated_video_pts" {
				p.video.observe(200, expired)
			}
			if reason := p.sourceStallReason(now, mediaAt, expired); reason != "source_video_stale" {
				t.Fatalf("unbounded %s: %q", kind, reason)
			}
		})
	}
}

func TestSourceExitReportsActualRecoveryBudget(t *testing.T) {
	p := &Producer{}
	now := time.Unix(100, 0)
	var result map[string]any
	if err := json.Unmarshal([]byte(p.sourceExitEvidence("source_video_stale", now, now.Add(13*time.Second))), &result); err != nil {
		t.Fatal(err)
	}
	if result["recovery_timeout_ms"] != float64(12000) {
		t.Fatal(result)
	}
}
