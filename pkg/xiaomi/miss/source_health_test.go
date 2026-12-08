package miss

import (
	"encoding/json"
	"github.com/AlexxIT/go2rtc/pkg/xiaomi/miss/cs2"
	"strings"
	"testing"
	"time"
)

func TestOnlyIncreasingVideoPTSRefreshesSourceHealth(t *testing.T) {
	var v videoProgress
	now := time.Unix(100, 0)
	if v.observe(100, now) {
		t.Fatal("one frame proves no advancement")
	}
	if _, ok := v.age(now); ok {
		t.Fatal("unmeasured source advertised freshness")
	}
	if !v.observe(101, now.Add(time.Second)) {
		t.Fatal("increasing PTS ignored")
	}
	if v.observe(101, now.Add(2*time.Second)) || v.observe(99, now.Add(3*time.Second)) {
		t.Fatal("duplicate/reordered PTS refreshed health")
	}
	if age, _ := v.age(now.Add(4 * time.Second)); age != 3000 {
		t.Fatalf("age=%d", age)
	}
}

func TestSourceHealthDeclaresPresentationUnmeasured(t *testing.T) {
	p := &Producer{}
	raw, e := json.Marshal(p)
	if e != nil {
		t.Fatal(e)
	}
	var body map[string]any
	if e = json.Unmarshal(raw, &body); e != nil {
		t.Fatal(e)
	}
	h := body["source_health"].(map[string]any)
	if h["video_fresh"] != false || h["video_age_ms"] != nil || h["presentation"] != "unmeasured" {
		t.Fatalf("health=%v", h)
	}
}

type fixtureTransportReporter struct{ Conn }

func (f *fixtureTransportReporter) TransportStats() cs2.TransportStats {
	return cs2.TransportStats{Peer: "192.0.2.9:1234", Route: "relay", ACKIntervalMS: 10, ACKDatagrams: 7}
}

func TestTransportCountersDoNotCertifyVideoOrPresentation(t *testing.T) {
	p := &Producer{client: &Client{Conn: &fixtureTransportReporter{}}}
	raw, e := json.Marshal(p)
	if e != nil {
		t.Fatal(e)
	}
	var value map[string]any
	if e = json.Unmarshal(raw, &value); e != nil {
		t.Fatal(e)
	}
	transport := value["transport_stats"].(map[string]any)
	health := value["source_health"].(map[string]any)
	if transport["route"] != "relay" || transport["ack_datagrams"] != float64(7) {
		t.Fatal(transport)
	}
	if health["video_fresh"] != false || health["presentation"] != "unmeasured" {
		t.Fatal("transport progress certified video", health)
	}
}

func TestDisconnectedTransportCannotRetainFreshVideo(t *testing.T) {
	if !transportHealthy(nil) || !transportHealthy(&cs2.TransportStats{}) {
		t.Fatal("healthy or non-CS2 transport rejected")
	}
	if transportHealthy(&cs2.TransportStats{LastError: "missing sequence"}) {
		t.Fatal("failed transport remained healthy")
	}
	closed := &cs2.TransportStats{}
	closed.Channels[2] = &cs2.ChannelStats{Closed: true}
	if transportHealthy(closed) {
		t.Fatal("closed media channel remained healthy")
	}
}

func TestSourceExitKeepsFailureEvidenceWithoutConnectionURL(t *testing.T) {
	p := &Producer{client: &Client{Conn: &fixtureTransportReporter{}}}
	p.URL = "xiaomi://private-user:private-password@host?token=private-token"
	now := time.Unix(100, 0)
	p.video.observe(10, now)
	p.video.observe(11, now.Add(time.Second))
	var value map[string]any
	raw := p.sourceExitEvidence("source_video_stale", now.Add(7*time.Second), now.Add(8*time.Second))
	if err := json.Unmarshal([]byte(raw), &value); err != nil {
		t.Fatal(err)
	}
	if value["reason"] != "source_video_stale" || value["video_age_ms"] != float64(7000) || value["media_age_ms"] != float64(1000) || value["presentation"] != "unmeasured" {
		t.Fatal(value)
	}
	if strings.Contains(raw, "private-") || value["transport"] == nil {
		t.Fatal("exit evidence leaked URL or omitted transport counters")
	}
}

func TestCameraClockEvidencePreservesPTSAndDoesNotClaimUTC(t *testing.T) {
	p := &Producer{}
	at := time.UnixMilli(1780000000000)
	p.video.observe(123456, at)
	if p.video.timestampEvidence() != nil {
		t.Fatal("first packet was treated as advancing source evidence")
	}
	p.video.observe(123496, at.Add(40*time.Millisecond))
	p.video.observe(123496, at.Add(time.Second))
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	if err = json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	evidence := body["source_timestamp"].(map[string]any)
	if evidence["camera_timestamp_ms"] != float64(123496) || evidence["received_utc_ms"] != float64(at.Add(40*time.Millisecond).UnixMilli()) || evidence["basis"] != "camera_clock_unverified" {
		t.Fatalf("camera/host clocks conflated: %v", evidence)
	}
}

func TestMonotonicBackwardTimestampsAdoptClockResetAfterThreeFrames(t *testing.T) {
	var v videoProgress
	now := time.Unix(200, 0)
	v.observe(10000, now)
	if !v.observe(10040, now.Add(40*time.Millisecond)) {
		t.Fatal("initial forward PTS rejected")
	}
	// Single backward reordered packet must not refresh health.
	if v.observe(50, now.Add(time.Second)) {
		t.Fatal("single backward frame accepted as clock reset")
	}
	// Repeated/non-increasing backward packet must reset candidate streak and fail.
	if v.observe(50, now.Add(1100*time.Millisecond)) {
		t.Fatal("duplicate backward PTS accepted")
	}
	// Three strictly increasing backward timestamps adopt the new epoch.
	if v.observe(90, now.Add(1200*time.Millisecond)) {
		t.Fatal("2 monotonic frames accepted too early")
	}
	if !v.observe(130, now.Add(1300*time.Millisecond)) {
		t.Fatal("3 consecutive monotonic frames failed to adopt clock reset")
	}
	if ev := v.timestampEvidence(); ev == nil || ev.CameraPTS != 130 {
		t.Fatalf("expected new epoch PTS=130, got %+v", ev)
	}
}
