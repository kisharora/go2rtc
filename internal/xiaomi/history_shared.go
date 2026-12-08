package xiaomi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/AlexxIT/go2rtc/internal/streams"
	"github.com/AlexxIT/go2rtc/pkg/core"
	"github.com/AlexxIT/go2rtc/pkg/xiaomi/miss"
)

var historyMetadataCache = struct {
	sync.Mutex
	values map[string]historyIdentity
}{values: map[string]historyIdentity{}}

type historyIdentity struct {
	model, firmware string
	expires         time.Time
}

func historyIdentityFor(src string, stream *streams.Stream) historyIdentity {
	historyMetadataCache.Lock()
	defer historyMetadataCache.Unlock()
	if value := historyMetadataCache.values[src]; time.Now().Before(value.expires) {
		return value
	}
	value := historyIdentity{expires: time.Now().Add(30 * time.Second)}
	for _, raw := range stream.SourceURLs() {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "xiaomi" {
			continue
		}
		value.model = u.Query().Get("model")
		if u.User != nil {
			if body, e := cloudUserRequest(u.User, "/v2/home/device_list_page", "{}"); e == nil {
				value.firmware = sdkProbeFirmware(body, u.Query().Get("did"), value.model)
				if value.firmware != "" {
					value.expires = time.Now().Add(5 * time.Minute)
				}
			}
		}
		break
	}
	historyMetadataCache.values[src] = value
	return value
}

// A packet-discarding shared consumer pins the one live native producer only
// while CH1 work runs. It does not change CH2, stop another viewer, or retain
// a camera after an HTTP operation has finished.
type historyPin struct{ core.Connection }

func newHistoryPin() *historyPin {
	return &historyPin{Connection: core.Connection{
		ID: core.NewID(), FormatName: "argus-history-pin", Medias: []*core.Media{{Kind: core.KindVideo, Direction: core.DirectionSendonly, Codecs: []*core.Codec{{Name: core.CodecAny}}}},
	}}
}
func (p *historyPin) AddTrack(media *core.Media, codec *core.Codec, track *core.Receiver) error {
	sender := core.NewSender(media, track.Codec)
	sender.Handler = func(*core.Packet) {}
	sender.HandleRTP(track)
	p.Senders = append(p.Senders, sender)
	return nil
}
func (p *historyPin) Start() error { return nil }

func pinHistoryProducer(stream *streams.Stream) (*miss.Producer, func(), error) {
	pin := newHistoryPin()
	if err := stream.AddConsumer(pin); err != nil {
		_ = pin.Stop()
		return nil, nil, err
	}
	close := func() { stream.RemoveConsumer(pin) }
	conns := stream.LiveConns()
	if len(conns) == 1 {
		if producer, ok := conns[0].(*miss.Producer); ok {
			return producer, close, nil
		}
	}
	close()
	return nil, nil, miss.ErrHistoryUnverified
}

func historyJSON(w http.ResponseWriter, src, state string, fields map[string]any) {
	if fields == nil {
		fields = map[string]any{}
	}
	fields["api_version"], fields["camera_id"], fields["state"] = 1, src, state
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(fields)
}
func historyFailure(w http.ResponseWriter, src string, err error) {
	state, retry := "error", true
	switch {
	case errors.Is(err, miss.ErrHistoryBusy):
		state = "busy"
	case errors.Is(err, miss.ErrHistoryUnverified):
		state, retry = "unverified", false
	case errors.Is(err, context.DeadlineExceeded):
		state = "timeout"
	case errors.Is(err, context.Canceled):
		state, retry = "cancelled", false
	}
	log.Warn().Err(err).Str("camera", src).Str("state", state).Msg("[history] failure")
	historyJSON(w, src, state, map[string]any{"retryable": retry, "reason": "Camera History operation did not complete; live ownership is retained"})
}
func historyBody(r *http.Request, dst any) error {
	decoder := json.NewDecoder(io.LimitReader(r.Body, 2049))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return fmt.Errorf("extra History body")
	}
	return nil
}

func parseHistoryWindow(r *http.Request) (time.Time, time.Time, bool) {
	var body struct {
		From string `json:"from_utc"`
		To   string `json:"to_utc"`
	}
	if historyBody(r, &body) != nil {
		return time.Time{}, time.Time{}, false
	}
	from, e1 := time.Parse(time.RFC3339Nano, body.From)
	to, e2 := time.Parse(time.RFC3339Nano, body.To)
	if e1 != nil || e2 != nil || !from.Before(to) || to.Sub(from) > 48*time.Hour {
		return time.Time{}, time.Time{}, false
	}
	return from, to, true
}

func pinAndRunHistory(ctx context.Context, src string, stream *streams.Stream, op func(*miss.Producer) error) error {
	for attempt := 0; attempt < 2; attempt++ {
		producer, release, err := pinHistoryProducer(stream)
		if err != nil {
			return err
		}
		err = op(producer)
		if err == nil {
			release()
			return nil
		}
		if attempt == 0 && errors.Is(err, miss.ErrHistoryChannelReset) && ctx.Err() == nil {
			log.Warn().Str("camera", src).Msg("[history] CH1 ended on previous request; rotating camera session once")
			rotErr := stream.RotateConn(producer)
			release()
			if rotErr != nil {
				return err
			}
			continue
		}
		release()
		return err
	}
	return miss.ErrHistoryChannelReset
}

func serveSharedHistory(w http.ResponseWriter, r *http.Request, src, operation string, stream *streams.Stream, identity historyIdentity) {
	ctx, cancel := context.WithTimeout(r.Context(), 55*time.Second)
	defer cancel()
	switch operation {
	case "timeline":
		from, to, ok := parseHistoryWindow(r)
		if !ok {
			historyJSON(w, src, "invalid_request", nil)
			return
		}
		var clips []miss.HistoryClip
		var spans []miss.HistoryEventSpan
		err := pinAndRunHistory(ctx, src, stream, func(producer *miss.Producer) error {
			var e error
			clips, e = producer.HistoryCatalogue(ctx, identity.firmware)
			if e != nil {
				return e
			}
			if miss.HistoryEventsSupported(identity.model, identity.firmware) {
				events, evErr := producer.HistoryEvents(ctx, identity.firmware)
				if evErr != nil {
					log.Warn().Err(evErr).Str("camera", src).Msg("[history] events fetch skipped")
				} else {
					inWindow := make([]miss.HistoryEvent, 0, len(events))
					for _, ev := range events {
						if !ev.Time.Before(from) && !ev.Time.After(to) {
							inWindow = append(inWindow, ev)
						}
					}
					spans = miss.BuildEventSpans(inWindow, 6*time.Second, 6*time.Second)
				}
			}
			return nil
		})
		if err != nil {
			historyFailure(w, src, err)
			return
		}
		selected := make([]miss.HistoryClip, 0)
		for _, clip := range clips {
			if clip.End.After(from) && clip.Start.Before(to) {
				selected = append(selected, clip)
			}
		}
		if spans == nil {
			spans = make([]miss.HistoryEventSpan, 0)
		}
		state := "ready"
		if len(selected) == 0 {
			state = "empty"
		}
		historyJSON(w, src, state, map[string]any{"clips": selected, "events": spans})
		log.Info().Str("camera", src).Int("clips", len(selected)).Int("events", len(spans)).Msg("[history] catalogue complete")
	case "events":
		from, to, ok := parseHistoryWindow(r)
		if !ok {
			historyJSON(w, src, "invalid_request", nil)
			return
		}
		var events []miss.HistoryEvent
		err := pinAndRunHistory(ctx, src, stream, func(producer *miss.Producer) error {
			var e error
			events, e = producer.HistoryEvents(ctx, identity.firmware)
			return e
		})
		if err != nil {
			historyFailure(w, src, err)
			return
		}
		selected := make([]miss.HistoryEvent, 0)
		for _, ev := range events {
			if !ev.Time.Before(from) && !ev.Time.After(to) {
				selected = append(selected, ev)
			}
		}
		historyJSON(w, src, "ready", map[string]any{"events": selected})
		log.Info().Str("camera", src).Int("events", len(selected)).Msg("[history] events complete")
	case "download":
		var body struct {
			ClipID string `json:"clip_id"`
		}
		if historyBody(r, &body) != nil || len(body.ClipID) > 128 {
			historyJSON(w, src, "invalid_request", nil)
			return
		}
		var raw []byte
		var clip miss.HistoryClip
		err := pinAndRunHistory(ctx, src, stream, func(producer *miss.Producer) error {
			var e error
			raw, clip, e = producer.HistoryFile(ctx, identity.firmware, body.ClipID)
			return e
		})
		if err != nil {
			historyFailure(w, src, err)
			return
		}
		path, cleanup, err := prepareHistoryMP4(ctx, raw, clip)
		if cleanup != nil {
			defer cleanup()
		}
		if err != nil {
			historyFailure(w, src, err)
			return
		}
		file, err := os.Open(path)
		if err != nil {
			historyFailure(w, src, err)
			return
		}
		defer file.Close()
		stat, err := file.Stat()
		if err != nil {
			historyFailure(w, src, err)
			return
		}
		w.Header().Set("Content-Type", "video/mp4")
		w.Header().Set("X-Argus-Complete-Clip", "1")
		w.Header().Set("Content-Length", strconv.FormatInt(stat.Size(), 10))
		http.ServeContent(w, r, "recording.mp4", time.Time{}, file)
		log.Info().Str("camera", src).Int64("bytes", stat.Size()).Msg("[history] complete recording delivered")
	}
}

var historyRemuxSlots = make(chan struct{}, 2)

func prepareHistoryMP4(ctx context.Context, raw []byte, clip miss.HistoryClip) (string, func(), error) {
	select {
	case historyRemuxSlots <- struct{}{}:
		defer func() { <-historyRemuxSlots }()
	case <-ctx.Done():
		return "", nil, ctx.Err()
	}
	if len(raw) == 0 || len(raw) > 20<<20 {
		return "", nil, miss.ErrHistoryBounds
	}
	directory, err := os.MkdirTemp("", "argus-history-clip-")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { _ = os.RemoveAll(directory) }
	input, output := filepath.Join(directory, "source.bin"), filepath.Join(directory, "recording.mp4")
	if err = os.WriteFile(input, raw, 0600); err != nil {
		return "", cleanup, err
	}
	var info struct {
		Streams []struct {
			Codec string `json:"codec_name"`
		} `json:"streams"`
		Format struct {
			Duration string `json:"duration"`
		} `json:"format"`
	}
	probe, e := exec.CommandContext(ctx, "ffprobe", "-v", "error", "-select_streams", "v:0", "-show_entries", "stream=codec_name:format=duration", "-of", "json", input).Output()
	if e != nil || json.Unmarshal(probe, &info) != nil || len(info.Streams) != 1 {
		return "", cleanup, fmt.Errorf("History media probe failed")
	}
	duration, e := strconv.ParseFloat(info.Format.Duration, 64)
	if e != nil || duration <= 0 || duration > clip.End.Sub(clip.Start).Seconds()+2 || duration < clip.End.Sub(clip.Start).Seconds()-2 {
		return "", cleanup, fmt.Errorf("History catalogue and media duration disagree: got=%.2fs want=%.2fs clip=%s (err=%v)", duration, clip.End.Sub(clip.Start).Seconds(), clip.ID, e)
	}
	args := []string{"-v", "error", "-nostdin", "-i", input, "-map", "0:v:0", "-map", "0:a:0?", "-c:v", "copy"}
	if info.Streams[0].Codec == "hevc" {
		args = append(args, "-tag:v", "hvc1")
	} else if info.Streams[0].Codec != "h264" {
		return "", cleanup, fmt.Errorf("Unverified History video codec")
	}
	args = append(args, "-c:a", "aac", "-movflags", "+faststart", output)
	if e = exec.CommandContext(ctx, "ffmpeg", args...).Run(); e != nil {
		return "", cleanup, fmt.Errorf("History remux failed")
	}
	stat, e := os.Stat(output)
	if e != nil || stat.Size() < 24 || stat.Size() > 32<<20 {
		return "", cleanup, miss.ErrHistoryBounds
	}
	if e = os.Chmod(output, 0600); e != nil {
		return "", cleanup, e
	}
	return output, cleanup, nil
}
