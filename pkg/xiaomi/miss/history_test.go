package miss

import (
	"context"
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"github.com/AlexxIT/go2rtc/pkg/xiaomi/crypto"
)

type fixtureHistoryChannel struct {
	frames         [][]byte
	writes, closes int
	readErr        error
}

func (f *fixtureHistoryChannel) WriteFrame(context.Context, []byte) error { f.writes++; return nil }
func (f *fixtureHistoryChannel) ReadFrame(ctx context.Context) ([]byte, error) {
	if len(f.frames) > 0 {
		v := f.frames[0]
		f.frames = f.frames[1:]
		return v, nil
	}
	if f.readErr != nil {
		return nil, f.readErr
	}
	<-ctx.Done()
	return nil, ctx.Err()
}
func (f *fixtureHistoryChannel) Close() error { f.closes++; return nil }
func encryptedHistoryFixture(t *testing.T, key, plain []byte) []byte {
	t.Helper()
	v, e := crypto.Encode(plain, key)
	if e != nil {
		t.Fatal(e)
	}
	return v
}

func TestActualModelHistoryGateNeverSendsCommands(t *testing.T) {
	for _, model := range []string{"chuangmi.camera.021a04", "chuangmi.camera.ipc019", "chuangmi.camera.026c05", "isa.camera.hlc8a", "isa.camera.500dh"} {
		c := &Client{model: model}
		if _, e := c.OpenHistory(context.Background(), "unverified-firmware"); !errors.Is(e, ErrHistoryUnverified) {
			t.Fatalf("model %s unexpectedly enabled: %v", model, e)
		}
	}
}

func TestProbedFirmwareProfilesAreExact(t *testing.T) {
	for _, p := range []struct {
		model, firmware string
		events          bool
	}{
		{"chuangmi.camera.021a04", "4.3.4_0407", true},
		{"chuangmi.camera.021a04", "4.6.0_0442", true},
		{"chuangmi.camera.ipc019", "4.3.9_0445", false},
		{"chuangmi.camera.026c05", "4.5.6_0450", true},
		{"chuangmi.camera.026c05", "4.6.0_0453", true},
		{"chuangmi.camera.026c05", "4.6.0_0455", true},
	} {
		if !HistoryVerified(p.model, p.firmware) {
			t.Fatalf("%s@%s not verified", p.model, p.firmware)
		}
		if HistoryEventsSupported(p.model, p.firmware) != p.events {
			t.Fatalf("%s@%s events=%v want=%v", p.model, p.firmware, HistoryEventsSupported(p.model, p.firmware), p.events)
		}
		if HistoryVerified(p.model, p.firmware+"1") || HistoryVerified("chuangmi.camera.unknown", p.firmware) {
			t.Fatalf("%s@%s profile is not exact", p.model, p.firmware)
		}
	}
}

func TestHistoryReplyBoundedAndCommandCorrelated(t *testing.T) {
	key := make([]byte, 32)
	first := binary.LittleEndian.AppendUint32(nil, 6)
	first = binary.LittleEndian.AppendUint32(first, 12)
	first = binary.LittleEndian.AppendUint32(first, 7) // Unknown status preserved separately.
	first = append(first, 0, 0, 0, 0)
	c := &fixtureHistoryChannel{frames: [][]byte{encryptedHistoryFixture(t, key, first), encryptedHistoryFixture(t, key, []byte{1, 2, 3, 4, 5, 6, 7, 8})}}
	transfer := &HistoryTransfer{channel: c, key: key}
	payload, e := transfer.request(context.Background(), 6, nil)
	if e != nil || payload == nil || len(payload.Body) != 12 || payload.Status != 7 || c.writes != 1 {
		t.Fatalf("payload=%v error=%v writes=%d", payload, e, c.writes)
	}
	if transfer.declaredBytes != 12 || transfer.receivedBytes != 12 || transfer.responseFrames != 2 {
		t.Fatal("complete transfer diagnostics do not match the verified body")
	}
	wrong := binary.LittleEndian.AppendUint32(nil, 1)
	wrong = binary.LittleEndian.AppendUint32(wrong, 4)
	wrong = binary.LittleEndian.AppendUint32(wrong, 0)
	wrong = append(wrong, 0, 0, 0, 0)
	c.frames = [][]byte{encryptedHistoryFixture(t, key, wrong)}
	if _, e = transfer.request(context.Background(), 6, nil); !errors.Is(e, ErrHistoryCorrelation) {
		t.Fatal("accepted mismatched response", e)
	}
	if c.closes != 1 {
		t.Fatal("mismatch retained channel")
	}
}
func TestHistoryCancellationRetiresChannelAndLateReply(t *testing.T) {
	c := &fixtureHistoryChannel{}
	transfer := &HistoryTransfer{channel: c, key: make([]byte, 32)}
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	if _, e := transfer.request(ctx, 6, nil); !errors.Is(e, ErrHistoryIncomplete) {
		t.Fatal(e)
	}
	if _, e := transfer.request(context.Background(), 6, nil); !errors.Is(e, ErrHistoryCorrelation) {
		t.Fatal("late generation reused channel", e)
	}
	if c.writes != 1 || c.closes != 1 {
		t.Fatalf("writes=%d closes=%d", c.writes, c.closes)
	}
}
func TestHistoryRejectsOversizedAndUndeclaredFileReplies(t *testing.T) {
	for _, declared := range []uint32{0, historyMaxMessage + 1} {
		key := make([]byte, 32)
		raw := binary.LittleEndian.AppendUint32(nil, 1)
		raw = binary.LittleEndian.AppendUint32(raw, declared)
		raw = binary.LittleEndian.AppendUint32(raw, 0)
		c := &fixtureHistoryChannel{frames: [][]byte{encryptedHistoryFixture(t, key, raw)}}
		if _, e := (&HistoryTransfer{channel: c, key: key}).request(context.Background(), 1, nil); !errors.Is(e, ErrHistoryBounds) {
			t.Fatal("invalid declared file accepted", e)
		}
	}
}
func TestSDKCatalogueKeepsBoundariesAndRejectsAmbiguousData(t *testing.T) {
	data := make([]byte, 16)
	binary.LittleEndian.PutUint32(data, 1792281603)
	data[4] = 60
	data[6] = 2
	binary.LittleEndian.PutUint32(data[8:], 1792281663)
	data[12] = 60
	clips, e := ParseSDKCatalogue(data)
	if e != nil || len(clips) != 2 || clips[0].Start.Unix() != 1792281603 || clips[0].End.Unix() != 1792281663 {
		t.Fatalf("clips=%v error=%v", clips, e)
	}
	flagged := append([]byte(nil), data...)
	flagged[7] = 1
	zeroTimestamp := append([]byte(nil), data...)
	clear(zeroTimestamp[:4])
	for _, bad := range [][]byte{data[:15], zeroTimestamp, flagged, {}} {
		if _, e = ParseSDKCatalogue(bad); e == nil {
			t.Fatal("ambiguous catalogue accepted")
		}
	}
}

func TestHistoryRejectsShortEncryptedAndTruncatedHeader(t *testing.T) {
	key := make([]byte, 32)
	for _, frame := range [][]byte{{1, 2}, encryptedHistoryFixture(t, key, make([]byte, 8))} {
		c := &fixtureHistoryChannel{frames: [][]byte{frame}}
		if _, e := (&HistoryTransfer{channel: c, key: key}).request(context.Background(), 6, nil); !errors.Is(e, ErrHistoryBounds) || c.closes != 1 {
			t.Fatalf("short reply error=%v closes=%d", e, c.closes)
		}
	}
}

func TestHistoryRequestCannotExceedNativeBound(t *testing.T) {
	c := &fixtureHistoryChannel{}
	if _, e := (&HistoryTransfer{channel: c, key: make([]byte, 32)}).request(context.Background(), 6, make([]byte, 2041)); !errors.Is(e, ErrHistoryBounds) || c.writes != 0 {
		t.Fatalf("oversized request error=%v writes=%d", e, c.writes)
	}
}

func TestParseSDKEventsAndMultiReply(t *testing.T) {
	key := make([]byte, 32)
	msg1 := make([]byte, 44+64)
	binary.LittleEndian.PutUint32(msg1[4:], 2) // total=2
	binary.LittleEndian.PutUint32(msg1[8:], 1) // index=1
	binary.LittleEndian.PutUint64(msg1[44:], 1796220000)
	binary.LittleEndian.PutUint32(msg1[52:], 0) // motion
	binary.LittleEndian.PutUint64(msg1[76:], 1796220060)
	binary.LittleEndian.PutUint32(msg1[84:], 1) // person

	msg2 := make([]byte, 44+32)
	binary.LittleEndian.PutUint32(msg2[4:], 2) // total=2
	binary.LittleEndian.PutUint32(msg2[8:], 2) // index=2
	binary.LittleEndian.PutUint64(msg2[44:], 1796220060)
	binary.LittleEndian.PutUint32(msg2[52:], 0) // duplicate timestamp lower priority

	wire := &fixtureHistoryChannel{frames: [][]byte{
		serviceReply(t, key, historyEventsCommand, msg1),
		serviceReply(t, key, historyEventsCommand, msg2),
	}}
	events, err := (&HistoryTransfer{channel: wire, key: key}).requestEvents(context.Background())
	if err != nil || len(events) != 2 {
		t.Fatalf("events=%v err=%v", events, err)
	}
	if events[0].Kind != "motion" || events[1].Kind != "person" || events[1].Time.Unix() != 1796220060 {
		t.Fatalf("unexpected events=%v", events)
	}
	t0 := time.Unix(1796220000, 0).UTC()
	spans := BuildEventSpans([]HistoryEvent{
		{Time: t0.Add(10 * time.Second), Kind: "motion"},
		{Time: t0, Kind: "motion"},
		{Time: t0.Add(5 * time.Second), Kind: "person"},
		{Time: t0.Add(90 * time.Second), Kind: "motion"},
	}, 15*time.Second, 20*time.Second)
	if len(spans) != 3 {
		t.Fatalf("expected 3 merged spans, got %v", spans)
	}
	if spans[0].Kind != "motion" || !spans[0].Start.Equal(t0) || !spans[0].End.Equal(t0.Add(25*time.Second)) {
		t.Fatalf("span[0]=%v", spans[0])
	}
	if spans[1].Kind != "person" || !spans[1].Start.Equal(t0.Add(5*time.Second)) || !spans[1].End.Equal(t0.Add(20*time.Second)) {
		t.Fatalf("span[1]=%v", spans[1])
	}
	if spans[2].Kind != "motion" || !spans[2].Start.Equal(t0.Add(90*time.Second)) {
		t.Fatalf("span[2]=%v", spans[2])
	}
}

func TestHistoryNonzeroStatusZeroDeclaredKeepsChannelOpen(t *testing.T) {
	key := make([]byte, 32)
	errReply := make([]byte, 12)
	binary.LittleEndian.PutUint32(errReply[0:], 1)
	binary.LittleEndian.PutUint32(errReply[4:], 0)
	binary.LittleEndian.PutUint32(errReply[8:], 2) // status != 0

	okBody := []byte("ok")
	okReply := serviceReply(t, key, historyCatalogueCommand, okBody)
	wire := &fixtureHistoryChannel{frames: [][]byte{encryptedHistoryFixture(t, key, errReply), okReply}}
	transfer := &HistoryTransfer{channel: wire, key: key}

	reply, err := transfer.request(context.Background(), 1, nil)
	if err != nil || reply.Status != 2 || wire.closes != 0 || transfer.ended {
		t.Fatalf("expected clean error reply without closing CH1: reply=%v err=%v closes=%d ended=%v", reply, err, wire.closes, transfer.ended)
	}
	next, err := transfer.request(context.Background(), historyCatalogueCommand, nil)
	if err != nil || next.Status != 0 || string(next.Body) != string(okBody) {
		t.Fatalf("expected subsequent request to reuse CH1 cleanly: next=%v err=%v", next, err)
	}
}

func TestRequestEventsDrainsBeyondThirtyTwoChunks(t *testing.T) {
	key := make([]byte, 32)
	const totalChunks = 40
	frames := make([][]byte, 0, totalChunks)
	for i := 1; i <= totalChunks; i++ {
		msg := make([]byte, 44+32)
		binary.LittleEndian.PutUint32(msg[4:], totalChunks)
		binary.LittleEndian.PutUint32(msg[8:], uint32(i))
		binary.LittleEndian.PutUint64(msg[44:], uint64(1796220000+i))
		binary.LittleEndian.PutUint32(msg[52:], 0)
		frames = append(frames, serviceReply(t, key, historyEventsCommand, msg))
	}
	wire := &fixtureHistoryChannel{frames: frames}
	transfer := &HistoryTransfer{channel: wire, key: key}
	events, err := transfer.requestEvents(context.Background())
	if err != nil || len(events) != totalChunks || len(wire.frames) != 0 {
		t.Fatalf("expected all %d chunks drained: got=%d remaining=%d err=%v", totalChunks, len(events), len(wire.frames), err)
	}
}
