package miss

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/AlexxIT/go2rtc/pkg/xiaomi/miss/cs2"
)

var ErrHistoryBusy = errors.New("miss: history transfer is busy")

// Catalogue entries are the only permissible file identities. A caller's time
// cursor is never passed directly to the camera's complete-file command.
type HistoryClip struct {
	ID          string    `json:"id"`
	Start       time.Time `json:"start_utc"`
	End         time.Time `json:"end_utc"`
	PrecisionMs int       `json:"precision_ms"`
	ClipType    int       `json:"clip_type,omitempty"`
}

func parseProfileCatalogue(body []byte) ([]HistoryClip, error) {
	if len(body) == 0 || len(body)%8 != 0 || len(body)/8 > historyMaxClips {
		return nil, ErrHistoryBounds
	}
	clips := make([]HistoryClip, 0, len(body)/8)
	seen := make(map[uint32]bool)
	for offset := 0; offset < len(body); offset += 8 {
		row := body[offset : offset+8]
		// Observed SDK tombstones carry bit 0; never turn them into footage.
		start := binary.LittleEndian.Uint32(row)
		if start == 0 || row[7]&1 != 0 {
			continue
		}
		copyRow := append([]byte(nil), row...)
		copyRow[7] = 0
		parsed, err := ParseSDKCatalogue(copyRow)
		if err != nil || seen[start] {
			return nil, ErrHistoryBounds
		}
		seen[start] = true
		clip := parsed[0]
		clips = append(clips, HistoryClip{ID: "sd_" + strconv.FormatUint(uint64(start), 10), Start: clip.Start, End: clip.End, PrecisionMs: 1000, ClipType: int(clip.Type)})
	}
	return clips, nil
}

// The successful channel lives with the existing native connection. Closing a
// successful HTTP request must not retire CH1, or every second seek would fail.
// A timed-out/malformed transfer remains quarantined until that native owner
// naturally closes; no late response is relabelled as a new request.
func (c *Client) withHistory(ctx context.Context, firmware string, probeModel string, work func(*HistoryTransfer) error) error {
	verified := HistoryVerified(c.model, firmware)
	diagnostic := probeModel == c.model && (probeModel == "chuangmi.camera.021a04" || probeModel == "chuangmi.camera.ipc019" || probeModel == "chuangmi.camera.026c05")
	if !verified && !diagnostic {
		return ErrHistoryUnverified
	}
	if !c.historyMu.TryLock() {
		return ErrHistoryBusy
	}
	defer c.historyMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.history != nil && c.history.isEnded() {
		return ErrHistoryChannelReset
	}
	if c.history == nil {
		conn, ok := c.Conn.(*cs2.Conn)
		if !ok {
			return ErrHistoryUnverified
		}
		channel, err := conn.OpenRDT(context.Background(), 1)
		if err != nil {
			return err
		}
		c.history = &HistoryTransfer{channel: channel, key: c.key}
	}
	return work(c.history)
}

func (c *Client) historyCatalogue(ctx context.Context, t *HistoryTransfer) ([]HistoryClip, error) {
	if time.Since(c.historyCatalogueAt) < 30*time.Second && c.historyClips != nil {
		return c.historyClips, nil
	}
	reply, err := t.request(ctx, historyCatalogueCommand, nil)
	if err != nil {
		return nil, err
	}
	if reply.Status != 0 {
		return nil, fmt.Errorf("miss: catalogue status %d", reply.Status)
	}
	clips, err := parseProfileCatalogue(reply.Body)
	if err != nil {
		return nil, err
	}
	c.historyClips, c.historyCatalogueAt = clips, time.Now()
	return clips, nil
}

func (p *Producer) HistoryCatalogue(ctx context.Context, firmware string) (out []HistoryClip, err error) {
	if p.client == nil || p.stopping.Load() {
		return nil, ErrHistoryUnverified
	}
	err = p.client.withHistory(ctx, firmware, "", func(t *HistoryTransfer) error {
		var e error
		out, e = p.client.historyCatalogue(ctx, t)
		return e
	})
	return
}

func (c *Client) historyEvents(ctx context.Context, t *HistoryTransfer) ([]HistoryEvent, error) {
	if time.Since(c.historyEventsAt) < 30*time.Second && c.historyEventItems != nil {
		return c.historyEventItems, nil
	}
	events, err := t.requestEvents(ctx)
	if err != nil {
		return nil, err
	}
	if events == nil {
		events = []HistoryEvent{}
	}
	c.historyEventItems, c.historyEventsAt = events, time.Now()
	return events, nil
}

func (p *Producer) HistoryEvents(ctx context.Context, firmware string) (out []HistoryEvent, err error) {
	if p.client == nil || p.stopping.Load() {
		return nil, ErrHistoryUnverified
	}
	if !HistoryEventsSupported(p.client.model, firmware) {
		return nil, nil
	}
	err = p.client.withHistory(ctx, firmware, "", func(t *HistoryTransfer) error {
		var e error
		out, e = p.client.historyEvents(ctx, t)
		return e
	})
	return
}

func (p *Producer) HistoryFile(ctx context.Context, firmware, id string) (body []byte, clip HistoryClip, err error) {
	if p.client == nil || p.stopping.Load() || !strings.HasPrefix(id, "sd_") {
		return nil, clip, ErrHistoryUnverified
	}
	err = p.client.withHistory(ctx, firmware, "", func(t *HistoryTransfer) error {
		catalogue, e := p.client.historyCatalogue(ctx, t)
		if e != nil {
			return e
		}
		found := false
		for _, item := range catalogue {
			if item.ID == id {
				clip = item
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("miss: clip is absent from the actual catalogue")
		}
		payload := binary.LittleEndian.AppendUint32(nil, uint32(clip.Start.Unix()))
		reply, e := t.request(ctx, 1, payload)
		if e != nil {
			return e
		}
		if reply.Status != 0 {
			return fmt.Errorf("miss: file status %d", reply.Status)
		}
		body = reply.Body
		return nil
	})
	return
}
