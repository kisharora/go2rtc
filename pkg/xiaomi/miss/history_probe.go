package miss

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/AlexxIT/go2rtc/pkg/xiaomi/miss/cs2"
)

// SDKProbeResult is evidence from a deliberate private, read-only canary. It
// never enables a production profile or promises that the body is playable.
type SDKProbeResult struct {
	Model              string              `json:"model"`
	CatalogueStatus    uint32              `json:"catalogue_status"`
	CatalogueBytes     int                 `json:"catalogue_bytes"`
	CatalogueSHA256    string              `json:"catalogue_sha256"`
	CatalogueRecords   int                 `json:"catalogue_records"`
	ValidRecords       int                 `json:"valid_records"`
	DurationHistogram  map[int]int         `json:"duration_seconds_histogram"`
	SelectedStartUTC   string              `json:"selected_start_utc,omitempty"`
	SelectedEndUTC     string              `json:"selected_end_utc,omitempty"`
	FileStatus         uint32              `json:"file_status"`
	FileBytes          int                 `json:"file_bytes"`
	FileSHA256         string              `json:"file_sha256,omitempty"`
	PrivateFile        string              `json:"private_file,omitempty"`
	FileDeclaredBytes  int                 `json:"file_declared_bytes"`
	FileReceivedBytes  int                 `json:"file_received_bytes"`
	FileResponseFrames int                 `json:"file_response_frames"`
	SharedLive         *SDKProbeLive       `json:"shared_live,omitempty"`
	Transport          *cs2.TransportStats `json:"transport,omitempty"`
}

// ProbeSDKHistory sends only SDK-observed commands 6 (catalogue) and 1 (a
// complete file selected from that catalogue). It uses an already authenticated
// Client that owns the normal per-camera native lease. The caller must keep
// this out of public capability/stream routes and require explicit operator
// opt-in. The installed SDK proves this dispatch family for 021a04 only here.
func (c *Client) ProbeSDKHistory(ctx context.Context, directory string) (*SDKProbeResult, error) {
	return c.ProbeSDKHistoryModel(ctx, directory, "chuangmi.camera.021a04")
}

// Explicit operator canaries may test the common read-only SDK contract for
// another actual MISS model. They never enable a public firmware profile.
func (c *Client) ProbeSDKHistoryModel(ctx context.Context, directory, model string) (out *SDKProbeResult, err error) {
	err = c.withHistory(ctx, "", model, func(t *HistoryTransfer) error {
		var e error
		out, e = c.probeSDKTransfer(ctx, directory, t)
		return e
	})
	return
}

func (c *Client) probeSDKTransfer(ctx context.Context, directory string, t *HistoryTransfer) (*SDKProbeResult, error) {
	conn, ok := c.Conn.(*cs2.Conn)
	if !ok {
		return nil, ErrHistoryUnverified
	}

	reply, err := t.request(ctx, historyCatalogueCommand, nil)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(reply.Body)
	out := &SDKProbeResult{Model: c.model, CatalogueStatus: reply.Status, DurationHistogram: make(map[int]int),
		CatalogueBytes: len(reply.Body), CatalogueSHA256: hex.EncodeToString(digest[:])}
	defer func() {
		snapshot := conn.TransportStats()
		out.Transport = &snapshot
	}()
	if len(reply.Body)%8 != 0 || len(reply.Body)/8 > historyMaxClips {
		return out, ErrHistoryBounds
	}
	out.CatalogueRecords = len(reply.Body) / 8
	var selected []byte
	var start, end time.Time
	now := time.Now().UTC()
	for offset := 0; offset < len(reply.Body); offset += 8 {
		row := reply.Body[offset : offset+8]
		// The SDK's exact 021a04 new-UI rule excludes bit-0 invalid entries.
		if binary.LittleEndian.Uint32(row) == 0 || row[7]&1 != 0 {
			continue
		}
		candidate := append([]byte(nil), row...)
		candidate[7] = 0
		clips, e := ParseSDKCatalogue(candidate)
		if e != nil {
			return out, e
		}
		out.ValidRecords++
		clip := clips[0]
		out.DurationHistogram[int(clip.End.Sub(clip.Start).Seconds())]++
		// A normal one-minute clip gives a matched clock/media check. Short
		// or clock-adjusted catalogue intervals need separate evidence.
		if ordinarySDKProbeClip(clip.Start, clip.End, now) &&
			(selected == nil || clip.Start.After(start)) {
			selected, start, end = candidate, clip.Start, clip.End
		}
	}
	if selected == nil {
		return out, fmt.Errorf("miss: no finished observed catalogue clip for private probe")
	}
	out.SelectedStartUTC, out.SelectedEndUTC = start.Format(time.RFC3339), end.Format(time.RFC3339)
	file, err := t.request(ctx, 1, selected[:4])
	out.FileDeclaredBytes, out.FileReceivedBytes, out.FileResponseFrames = t.declaredBytes, t.receivedBytes, t.responseFrames
	if err != nil {
		return out, err
	}
	out.FileStatus, out.FileBytes = file.Status, len(file.Body)
	digest = sha256.Sum256(file.Body)
	out.FileSHA256 = hex.EncodeToString(digest[:])
	if err = os.MkdirAll(directory, 0700); err != nil {
		return out, err
	}
	f, err := os.CreateTemp(directory, "sdk-probe-*.bin")
	if err != nil {
		return out, err
	}
	name := f.Name()
	if _, err = f.Write(file.Body); err != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return out, err
	}
	if err = f.Close(); err != nil {
		_ = os.Remove(name)
		return out, err
	}
	out.PrivateFile, err = filepath.Abs(name)
	return out, err
}

// SDKProbeLive measures concurrent source progress, not TV presentation.
type SDKProbeLive struct {
	ProducerID  uint32 `json:"producer_id"`
	BeforePTS   uint64 `json:"before_pts"`
	AfterPTS    uint64 `json:"after_pts"`
	BeforeAgeMs int64  `json:"before_age_ms"`
	AfterAgeMs  int64  `json:"after_age_ms"`
	BeforeFresh bool   `json:"before_fresh"`
	AfterFresh  bool   `json:"after_fresh"`
	Advanced    bool   `json:"advanced"`
	Stopping    bool   `json:"stopping"`
}

// ProbeSDKHistory reuses the running producer's authenticated connection.
// It never dials another peer, starts/stops media, or sends the playback-switch
// command. Closing its CH1 transfer retires only CH1; CH2 stays owned by Start.
func (p *Producer) ProbeSDKHistory(ctx context.Context, directory string) (*SDKProbeResult, error) {
	return p.ProbeSDKHistoryModel(ctx, directory, "chuangmi.camera.021a04")
}
func (p *Producer) ProbeSDKHistoryModel(ctx context.Context, directory, model string) (*SDKProbeResult, error) {
	if p.client == nil || p.stopping.Load() {
		return nil, ErrHistoryUnverified
	}
	before, known := p.video.age(time.Now())
	if !known || before < 0 || before >= videoStall.Milliseconds() {
		return nil, fmt.Errorf("miss: shared probe requires advancing live source")
	}
	live := &SDKProbeLive{ProducerID: p.ID, BeforeAgeMs: before, BeforeFresh: true}
	p.video.mu.Lock()
	live.BeforePTS = p.video.pts
	p.video.mu.Unlock()
	result, err := p.client.ProbeSDKHistoryModel(ctx, directory, model)
	live.AfterAgeMs, known = p.video.age(time.Now())
	live.AfterFresh = known && live.AfterAgeMs >= 0 && live.AfterAgeMs < videoStall.Milliseconds()
	p.video.mu.Lock()
	live.AfterPTS = p.video.pts
	p.video.mu.Unlock()
	live.Advanced = live.AfterPTS > live.BeforePTS
	live.Stopping = p.stopping.Load()
	if result == nil {
		result = &SDKProbeResult{Model: p.client.model}
	}
	result.SharedLive = live
	return result, err
}

func ordinarySDKProbeClip(start, end, now time.Time) bool {
	return end.Sub(start) == time.Minute &&
		end.Before(now.Add(-10*time.Minute)) &&
		start.After(now.Add(-7*24*time.Hour))
}
