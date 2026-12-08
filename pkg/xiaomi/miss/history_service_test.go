package miss

import (
	"context"
	"encoding/binary"
	"errors"
	"testing"
	"time"
)

func serviceReply(t *testing.T, key []byte, command uint32, body []byte) []byte {
	raw := binary.LittleEndian.AppendUint32(nil, command)
	raw = binary.LittleEndian.AppendUint32(raw, uint32(len(body)))
	raw = binary.LittleEndian.AppendUint32(raw, 0)
	raw = append(raw, body...)
	return encryptedHistoryFixture(t, key, raw)
}
func TestHistoryRepeatedFilesReuseOneCorrelatedChannel(t *testing.T) {
	key := make([]byte, 32)
	catalogue := make([]byte, 8)
	binary.LittleEndian.PutUint32(catalogue, 1792432800)
	catalogue[4] = 60
	wire := &fixtureHistoryChannel{frames: [][]byte{serviceReply(t, key, 6, catalogue), serviceReply(t, key, 1, []byte{1, 2, 3}), serviceReply(t, key, 1, []byte{4, 5, 6})}}
	client := &Client{model: "chuangmi.camera.021a04", history: &HistoryTransfer{channel: wire, key: key}}
	producer := &Producer{client: client}
	clips, err := producer.HistoryCatalogue(context.Background(), "4.3.4_0407")
	if err != nil || len(clips) != 1 {
		t.Fatalf("catalogue=%v %v", clips, err)
	}
	for i := 0; i < 2; i++ {
		body, clip, e := producer.HistoryFile(context.Background(), "4.3.4_0407", clips[0].ID)
		if e != nil || len(body) != 3 || clip.ID != clips[0].ID {
			t.Fatalf("file %d: %v %v", i, body, e)
		}
	}
	if wire.writes != 3 || wire.closes != 0 {
		t.Fatalf("requests=%d closes=%d", wire.writes, wire.closes)
	}
	if _, _, e := producer.HistoryFile(context.Background(), "4.3.4_0407", "sd_123"); e == nil || wire.writes != 3 {
		t.Fatal("invented clip sent a file request")
	}
}
func TestHistoryConcurrentWorkDoesNotStealTheActiveRequest(t *testing.T) {
	c := &Client{model: "chuangmi.camera.021a04", history: &HistoryTransfer{}}
	entered, leave, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		done <- c.withHistory(context.Background(), "4.3.4_0407", "", func(*HistoryTransfer) error { close(entered); <-leave; return nil })
	}()
	<-entered
	if err := c.withHistory(context.Background(), "4.3.4_0407", "", func(*HistoryTransfer) error { t.Fatal("overlapping request admitted"); return nil }); !errors.Is(err, ErrHistoryBusy) {
		t.Fatal(err)
	}
	close(leave)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.withHistory(ctx, "4.3.4_0407", "", func(*HistoryTransfer) error { t.Fatal("cancelled request admitted"); return nil }); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
func TestHistoryProfileCannotSpreadAcrossModelsOrFirmware(t *testing.T) {
	if !HistoryVerified("chuangmi.camera.021a04", "4.3.4_0407") {
		t.Fatal("preserved Gate evidence not selected")
	}
	for _, model := range []string{"chuangmi.camera.026c05", "chuangmi.camera.ipc019", "chuangmi.camera.021a04"} {
		if HistoryVerified(model, "unknown") {
			t.Fatal("unverified firmware enabled")
		}
	}
	row := make([]byte, 24)
	binary.LittleEndian.PutUint32(row, 1792432800)
	row[4] = 60
	binary.LittleEndian.PutUint32(row[8:], 1792432860)
	row[12] = 60
	row[15] = 1
	clips, e := parseProfileCatalogue(row)
	if e != nil || len(clips) != 1 || clips[0].PrecisionMs != 1000 || clips[0].End.Sub(clips[0].Start) != time.Minute {
		t.Fatalf("clips=%v err=%v", clips, e)
	}
	copy(row[16:], row[:8])
	if _, e = parseProfileCatalogue(row); e == nil {
		t.Fatal("ambiguous duplicate identity accepted")
	}
}

func TestHistoryWithHistoryReturnsChannelResetWhenEnded(t *testing.T) {
	c := &Client{model: "chuangmi.camera.021a04", history: &HistoryTransfer{ended: true}}
	err := c.withHistory(context.Background(), "4.3.4_0407", "", func(*HistoryTransfer) error {
		t.Fatal("ended transfer should not execute callback")
		return nil
	})
	if !errors.Is(err, ErrHistoryChannelReset) {
		t.Fatalf("err = %v, want ErrHistoryChannelReset", err)
	}
}
