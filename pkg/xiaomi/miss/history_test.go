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
	for _, p := range []struct{ model, firmware string }{
		{"chuangmi.camera.ipc019", "4.3.9_0445"},
		{"chuangmi.camera.026c05", "4.5.6_0450"},
		{"chuangmi.camera.026c05", "4.6.0_0453"},
	} {
		if !HistoryVerified(p.model, p.firmware) {
			t.Fatalf("%s@%s not verified", p.model, p.firmware)
		}
		if HistoryVerified(p.model, p.firmware+"1") || HistoryVerified("chuangmi.camera.021a04", p.firmware) {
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
