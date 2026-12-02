package miss

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestSDKProbeRejectsUnverifiedModelsBeforeTransport(t *testing.T) {
	for _, model := range []string{"", "chuangmi.camera.ipc019", "chuangmi.camera.026c05"} {
		c := &Client{model: model}
		result, err := c.ProbeSDKHistory(context.Background(), t.TempDir())
		if result != nil || !errors.Is(err, ErrHistoryUnverified) {
			t.Fatalf("unverified model %q accepted: %v", model, err)
		}
	}
}

func TestOrdinarySDKProbeClipBounds(t *testing.T) {
	now := time.Date(2026, 10, 19, 19, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		start    time.Time
		duration time.Duration
		want     bool
	}{
		{now.Add(-time.Hour), time.Minute, true},
		{now.Add(-time.Hour), 53 * time.Second, false},
		{now.Add(-time.Hour), 62 * time.Second, false},
		{now.Add(-time.Minute), time.Minute, false},
		{now.Add(-8 * 24 * time.Hour), time.Minute, false},
		{now.Add(time.Hour), time.Minute, false},
	} {
		if got := ordinarySDKProbeClip(tt.start, tt.start.Add(tt.duration), now); got != tt.want {
			t.Fatalf("duration=%s start=%s got=%v", tt.duration, tt.start, got)
		}
	}
}

func TestSharedSDKProbeRejectsAbsentOrUnstartedClient(t *testing.T) {
	if _, err := (&Producer{}).ProbeSDKHistory(context.Background(), t.TempDir()); err == nil {
		t.Fatal("absent live client accepted")
	}
	if _, err := (&Producer{client: &Client{}}).ProbeSDKHistory(context.Background(), t.TempDir()); err == nil {
		t.Fatal("unstarted live client accepted")
	}
}
