package miss

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/AlexxIT/go2rtc/pkg/xiaomi/crypto"
	"github.com/AlexxIT/go2rtc/pkg/xiaomi/miss/cs2"
)

var (
	ErrHistoryUnverified   = errors.New("miss: microSD protocol not verified for this model and firmware")
	ErrHistoryBounds       = errors.New("miss: history message exceeds bounds or has an invalid length")
	ErrHistoryCorrelation  = errors.New("miss: history response does not match the active request")
	ErrHistoryIncomplete   = errors.New("miss: history reply is incomplete")
	ErrHistoryChannelReset = errors.New("miss: history channel ended and requires session reset")
)

const (
	historyCatalogueCommand uint32 = 6
	historyEventsCommand    uint32 = 11
	// The installed SDK accepts a positive body length strictly below 20 MiB.
	historyMaxMessage     = (20 << 20) - 1
	historyMaxClips       = 20000
	historyMaxEvents      = 200000
	historyMaxEventChunks = 4096
)

var historyEventsRequest = []byte(`{"mac":"F1F2F3F4F5F6","time":""}`)

type historyProfile struct {
	model        string
	firmware     string
	evidence     string
	catalogue    bool
	completeFile bool
	events       bool
}

// Enable only the exact firmware with preserved live-sharing and complete-file
// evidence. Other models remain diagnostic canaries until independently proven.
var verifiedHistoryProfiles = map[string]historyProfile{
	"chuangmi.camera.021a04@4.3.4_0407": {
		model: "chuangmi.camera.021a04", firmware: "4.3.4_0407",
		evidence: "gate-history-ordinary11-validation.json", catalogue: true, completeFile: true, events: true,
	},
	// 2026-12-03 probe: 16,632 valid records + 3,380,742 B complete 2304x1296 HEVC + alaw file (60.04s).
	"chuangmi.camera.021a04@4.6.0_0442": {
		model: "chuangmi.camera.021a04", firmware: "4.6.0_0442",
		evidence: "probe-20261203-gate-hevc-1296p", catalogue: true, completeFile: true, events: true,
	},
	// 2026-10-20 shared probes: catalogue plus a complete 60 s HEVC 1080p +
	// G.711 file that decodes cleanly, with live staying fresh throughout.
	// Note: ipc019@4.3.9_0445 does not reply to RDT command 11 (events: false).
	"chuangmi.camera.ipc019@4.3.9_0445": {
		model: "chuangmi.camera.ipc019", firmware: "4.3.9_0445",
		evidence: "shared-probe-20261020-cam1", catalogue: true, completeFile: true, events: false,
	},
	"chuangmi.camera.026c05@4.5.6_0450": {
		model: "chuangmi.camera.026c05", firmware: "4.5.6_0450",
		evidence: "shared-probe-20261020-cam3-cam4", catalogue: true, completeFile: true, events: true,
	},
	"chuangmi.camera.026c05@4.6.0_0453": {
		model: "chuangmi.camera.026c05", firmware: "4.6.0_0453",
		evidence: "shared-probe-20261020-cam6", catalogue: true, completeFile: true, events: true,
	},
	// 2026-12-03 shared probe: 11,901 valid records + 5,742,032 B complete 1920x1080 HEVC + alaw file (60.04s) with live advancing.
	"chuangmi.camera.026c05@4.6.0_0455": {
		model: "chuangmi.camera.026c05", firmware: "4.6.0_0455",
		evidence: "shared-probe-20261203-cam6-hevc-1080p", catalogue: true, completeFile: true, events: true,
	},
}

func historyProfileFor(model, firmware string) (historyProfile, bool) {
	p, ok := verifiedHistoryProfiles[model+"@"+firmware]
	return p, ok && firmware != "" && p.model == model && p.firmware == firmware && p.evidence != "" && p.catalogue && p.completeFile
}

func HistoryVerified(model, firmware string) bool {
	_, ok := historyProfileFor(model, firmware)
	return ok
}

func HistoryEventsSupported(model, firmware string) bool {
	p, ok := historyProfileFor(model, firmware)
	return ok && p.events
}

// OpenHistory never sends a camera command for an unverified model/firmware.
// A transfer uses a dedicated leased native connection; it cannot steal live.
func (c *Client) OpenHistory(ctx context.Context, firmware string) (*HistoryTransfer, error) {
	if _, ok := historyProfileFor(c.model, firmware); !ok {
		return nil, ErrHistoryUnverified
	}
	conn, ok := c.Conn.(*cs2.Conn)
	if !ok {
		return nil, ErrHistoryUnverified
	}
	channel, err := conn.OpenRDT(ctx, 1)
	if err != nil {
		return nil, err
	}
	return &HistoryTransfer{channel: channel, key: c.key}, nil
}

type historyChannel interface {
	ReadFrame(context.Context) ([]byte, error)
	WriteFrame(context.Context, []byte) error
	Close() error
}

// HistoryTransfer permits only one bounded request at a time. A canceled,
// malformed or timed-out request closes CH1 permanently, preventing a late
// response from being accepted as a replacement request with the same opcode.
type HistoryTransfer struct {
	mu             sync.Mutex
	channel        historyChannel
	key            []byte
	ended          bool
	declaredBytes  int
	receivedBytes  int
	responseFrames int
}

// The status is in the 12-byte response header, outside the body. Its numeric
// meanings are unverified; a transport-complete reply does not imply success.
type historyReply struct {
	Status uint32
	Body   []byte
}

func (t *HistoryTransfer) Close() error { return t.channel.Close() }

func (t *HistoryTransfer) isEnded() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.ended
}

// request is deliberately private: verified profiles must choose read-only
// commands. Arbitrary callers cannot send speculative opcodes to a camera.
func (t *HistoryTransfer) writeCommand(ctx context.Context, command uint32, payload []byte) error {
	// Native miss_rdt_send bounds the entire plaintext request to 2048 bytes.
	if len(payload) > 2040 {
		return ErrHistoryBounds
	}
	raw := binary.LittleEndian.AppendUint32(nil, command)
	raw = binary.LittleEndian.AppendUint32(raw, uint32(len(payload)))
	raw = append(raw, payload...)
	encrypted, err := crypto.Encode(raw, t.key)
	if err != nil {
		return err
	}
	if err = t.channel.WriteFrame(ctx, encrypted); err != nil {
		t.ended = true
		_ = t.channel.Close()
		return err
	}
	return nil
}

func (t *HistoryTransfer) readReply(ctx context.Context, command uint32) (*historyReply, error) {
	var body []byte
	var status uint32
	declared := -1
	for {
		frame, readErr := t.channel.ReadFrame(ctx)
		if readErr != nil {
			t.ended = true
			_ = t.channel.Close()
			return nil, fmt.Errorf("%w: %w", ErrHistoryIncomplete, readErr)
		}
		if len(frame) < 8 {
			t.ended = true
			_ = t.channel.Close()
			return nil, ErrHistoryBounds
		}
		plain, decodeErr := crypto.Decode(frame, t.key)
		if decodeErr != nil {
			t.ended = true
			_ = t.channel.Close()
			return nil, decodeErr
		}
		t.responseFrames++
		if declared < 0 {
			if len(plain) < 12 {
				t.ended = true
				_ = t.channel.Close()
				return nil, ErrHistoryBounds
			}
			if binary.LittleEndian.Uint32(plain) != command {
				t.ended = true
				_ = t.channel.Close()
				return nil, ErrHistoryCorrelation
			}
			declared = int(binary.LittleEndian.Uint32(plain[4:]))
			t.declaredBytes = declared
			status = binary.LittleEndian.Uint32(plain[8:])
			// A zero-length success acknowledgement cannot prove EOF. When
			// status != 0 and declared == 0 with a 12-byte header, treat it
			// as an empty error reply without tearing down CH1.
			if (status == 0 && declared <= 0) || declared > historyMaxMessage {
				t.ended = true
				_ = t.channel.Close()
				return nil, ErrHistoryBounds
			}
			if declared == 0 {
				if len(plain) != 12 {
					t.ended = true
					_ = t.channel.Close()
					return nil, ErrHistoryBounds
				}
				return &historyReply{Status: status}, nil
			}
			body = append(body, plain[12:]...)
		} else {
			body = append(body, plain...)
		}
		t.receivedBytes = len(body)
		if len(body) > declared {
			t.ended = true
			_ = t.channel.Close()
			return nil, ErrHistoryBounds
		}
		if len(body) == declared {
			return &historyReply{Status: status, Body: body}, nil
		}
	}
}

func (t *HistoryTransfer) request(ctx context.Context, command uint32, payload []byte) (*historyReply, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ended {
		return nil, ErrHistoryCorrelation
	}
	t.declaredBytes, t.receivedBytes, t.responseFrames = 0, 0, 0
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	if err := t.writeCommand(ctx, command, payload); err != nil {
		return nil, err
	}
	return t.readReply(ctx, command)
}

func (t *HistoryTransfer) requestEvents(ctx context.Context) ([]HistoryEvent, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ended {
		return nil, ErrHistoryCorrelation
	}
	t.declaredBytes, t.receivedBytes, t.responseFrames = 0, 0, 0
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := t.writeCommand(ctx, historyEventsCommand, historyEventsRequest); err != nil {
		return nil, err
	}
	var events []HistoryEvent
	seen := make(map[int64]int)
	for chunk := 0; chunk < historyMaxEventChunks; chunk++ {
		reply, err := t.readReply(ctx, historyEventsCommand)
		if err != nil {
			return nil, err
		}
		if reply.Status != 0 {
			return nil, fmt.Errorf("miss: events status %d", reply.Status)
		}
		index, total, batch, err := ParseSDKEvents(reply.Body)
		if err != nil {
			return nil, err
		}
		for _, ev := range batch {
			ts := ev.Time.Unix()
			prev, exists := seen[ts]
			if !exists || eventPriority(ev.Kind) > eventPriority(eventKindForCode(prev)) {
				seen[ts] = ev.EventType
			}
			if !exists && len(events) < historyMaxEvents {
				events = append(events, ev)
			}
		}
		if total == 0 || index >= total {
			break
		}
	}
	// Rebuild in case higher-priority event replaced earlier type at the same second.
	if len(events) > 0 {
		for i := range events {
			if code, ok := seen[events[i].Time.Unix()]; ok {
				events[i].EventType = code
				events[i].Kind = eventKindForCode(code)
			}
		}
		sort.Slice(events, func(i, j int) bool {
			return events[i].Time.Before(events[j].Time)
		})
	}
	return events, nil
}

// SDClip preserves the actual catalogue boundary rather than rounding to a
// minute. Time is UTC; the camera clock offset must be established separately.
type SDClip struct {
	Start time.Time
	End   time.Time
	Type  byte
}

// HistoryEvent represents a timestamped detection marker returned by Xiaomi
// RDT command 11 (motion/area, person, pet, face, baby cry).
type HistoryEvent struct {
	Time      time.Time `json:"time_utc"`
	Kind      string    `json:"kind"`
	EventType int       `json:"event_type"`
}

// HistoryEventSpan merges nearby same-kind events into clean timeline bands.
type HistoryEventSpan struct {
	Start time.Time `json:"start_utc"`
	End   time.Time `json:"end_utc"`
	Kind  string    `json:"kind"`
}

// BuildEventSpans groups timestamped events per kind cleanly into timeline bands.
func BuildEventSpans(events []HistoryEvent, minSpan, mergeGap time.Duration) []HistoryEventSpan {
	if len(events) == 0 {
		return nil
	}
	byKind := make(map[string][]time.Time)
	for _, ev := range events {
		if ev.Kind == "" || ev.Time.IsZero() {
			continue
		}
		byKind[ev.Kind] = append(byKind[ev.Kind], ev.Time.UTC())
	}
	var out []HistoryEventSpan
	for kind, times := range byKind {
		sort.Slice(times, func(i, j int) bool { return times[i].Before(times[j]) })
		start := times[0]
		end := start.Add(minSpan)
		for _, t := range times[1:] {
			if !t.After(end.Add(mergeGap)) {
				candidateEnd := t.Add(minSpan)
				if candidateEnd.After(end) {
					end = candidateEnd
				}
			} else {
				out = append(out, HistoryEventSpan{Start: start, End: end, Kind: kind})
				start = t
				end = t.Add(minSpan)
			}
		}
		out = append(out, HistoryEventSpan{Start: start, End: end, Kind: kind})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Start.Equal(out[j].Start) {
			return eventPriority(out[i].Kind) < eventPriority(out[j].Kind)
		}
		return out[i].Start.Before(out[j].Start)
	})
	return out
}

func eventKindForCode(code int) string {
	switch code {
	case 0:
		return "motion"
	case 1:
		return "person"
	case 2, 3:
		return "pet"
	case 4, 5:
		return "face"
	case 7:
		return "baby_cry"
	default:
		return "other"
	}
}

func eventPriority(kind string) int {
	switch kind {
	case "face":
		return 5
	case "person":
		return 4
	case "baby_cry":
		return 3
	case "pet":
		return 2
	case "motion":
		return 1
	default:
		return 0
	}
}

// ParseSDKEvents decodes one RDT command 11 event reply message matching
// XmStreamClient + fac.java: total at [4:8], index at [8:12], 32-byte entries
// from offset 44 with LE int64 unix seconds + LE int32 eventType.
func ParseSDKEvents(body []byte) (index, total uint32, events []HistoryEvent, err error) {
	if len(body) < 12 {
		return 0, 0, nil, ErrHistoryBounds
	}
	total = binary.LittleEndian.Uint32(body[4:8])
	index = binary.LittleEndian.Uint32(body[8:12])
	if len(body) <= 44 {
		return index, total, nil, nil
	}
	events = make([]HistoryEvent, 0, (len(body)-44)/32)
	for offset := 44; offset+32 <= len(body); offset += 32 {
		row := body[offset : offset+32]
		tsSec := int64(binary.LittleEndian.Uint64(row[0:8]))
		evType := int(int32(binary.LittleEndian.Uint32(row[8:12])))
		if tsSec <= 0 {
			continue
		}
		events = append(events, HistoryEvent{
			Time:      time.Unix(tsSec, 0).UTC(),
			Kind:      eventKindForCode(evType),
			EventType: evType,
		})
	}
	return index, total, events, nil
}

// ParseSDKCatalogue reads the common official Xiaomi Home SDK layout: a
// body of 8-byte records (LE Unix seconds, u8 duration, unused,
// type, flags). It does not establish that any particular firmware uses it.
// Layout evidence is recorded in HISTORY-PROTOCOL.md beside the staged source.
func ParseSDKCatalogue(payload []byte) ([]SDClip, error) {
	if len(payload) == 0 || len(payload) > historyMaxMessage || len(payload)%8 != 0 || len(payload)/8 > historyMaxClips {
		return nil, ErrHistoryBounds
	}
	clips := make([]SDClip, 0, len(payload)/8)
	var previous int64
	for offset := 0; offset < len(payload); offset += 8 {
		row := payload[offset : offset+8]
		seconds := int64(binary.LittleEndian.Uint32(row))
		duration := int64(row[4])
		// Firmware-specific meanings of flag bits are not guessed. Invalid
		// or unsorted records fail loudly instead of fabricating empty card.
		if seconds < 1577836800 || seconds > 4102444800 || duration == 0 || row[7] != 0 || (previous != 0 && seconds < previous) {
			return nil, ErrHistoryBounds
		}
		start := time.Unix(seconds, 0).UTC()
		clips = append(clips, SDClip{Start: start, End: start.Add(time.Duration(duration) * time.Second), Type: row[6]})
		previous = seconds
	}
	return clips, nil
}
