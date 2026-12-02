package miss

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/AlexxIT/go2rtc/pkg/xiaomi/crypto"
	"github.com/AlexxIT/go2rtc/pkg/xiaomi/miss/cs2"
)

var (
	ErrHistoryUnverified  = errors.New("miss: microSD protocol not verified for this model and firmware")
	ErrHistoryBounds      = errors.New("miss: history message exceeds bounds or has an invalid length")
	ErrHistoryCorrelation = errors.New("miss: history response does not match the active request")
	ErrHistoryIncomplete  = errors.New("miss: history reply is incomplete")
)

const (
	historyCatalogueCommand uint32 = 6
	// The installed SDK accepts a positive body length strictly below 20 MiB.
	historyMaxMessage = (20 << 20) - 1
	historyMaxClips   = 20000
)

type historyProfile struct {
	model        string
	firmware     string
	evidence     string
	catalogue    bool
	completeFile bool
}

// Enable only the exact firmware with preserved live-sharing and complete-file
// evidence. Other models remain diagnostic canaries until independently proven.
var verifiedHistoryProfiles = map[string]historyProfile{
	"chuangmi.camera.021a04@4.3.4_0407": {
		model: "chuangmi.camera.021a04", firmware: "4.3.4_0407",
		evidence: "gate-history-ordinary11-validation.json", catalogue: true, completeFile: true,
	},
	// 2026-10-20 shared probes: catalogue plus a complete 60 s HEVC 1080p +
	// G.711 file that decodes cleanly, with live staying fresh throughout.
	"chuangmi.camera.ipc019@4.3.9_0445": {
		model: "chuangmi.camera.ipc019", firmware: "4.3.9_0445",
		evidence: "shared-probe-20261020-cam1", catalogue: true, completeFile: true,
	},
	"chuangmi.camera.026c05@4.5.6_0450": {
		model: "chuangmi.camera.026c05", firmware: "4.5.6_0450",
		evidence: "shared-probe-20261020-cam3-cam4", catalogue: true, completeFile: true,
	},
	"chuangmi.camera.026c05@4.6.0_0453": {
		model: "chuangmi.camera.026c05", firmware: "4.6.0_0453",
		evidence: "shared-probe-20261020-cam6", catalogue: true, completeFile: true,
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

// request is deliberately private: verified profiles must choose read-only
// commands. Arbitrary callers cannot send speculative opcodes to a camera.
func (t *HistoryTransfer) request(ctx context.Context, command uint32, payload []byte) (*historyReply, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ended {
		return nil, ErrHistoryCorrelation
	}
	t.declaredBytes, t.receivedBytes, t.responseFrames = 0, 0, 0
	// Native miss_rdt_send bounds the entire plaintext request to 2048 bytes.
	if len(payload) > 2040 {
		return nil, ErrHistoryBounds
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	raw := binary.LittleEndian.AppendUint32(nil, command)
	raw = binary.LittleEndian.AppendUint32(raw, uint32(len(payload)))
	raw = append(raw, payload...)
	encrypted, err := crypto.Encode(raw, t.key)
	if err != nil {
		return nil, err
	}
	if err = t.channel.WriteFrame(ctx, encrypted); err != nil {
		t.ended = true
		_ = t.channel.Close()
		return nil, err
	}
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
			// A zero-length file acknowledgement cannot prove EOF. We do not
			// infer successful completion from idle time or a short trailer.
			if declared <= 0 || declared > historyMaxMessage {
				t.ended = true
				_ = t.channel.Close()
				return nil, ErrHistoryBounds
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

// SDClip preserves the actual catalogue boundary rather than rounding to a
// minute. Time is UTC; the camera clock offset must be established separately.
type SDClip struct {
	Start time.Time
	End   time.Time
	Type  byte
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
