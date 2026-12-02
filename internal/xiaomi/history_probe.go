package xiaomi

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/AlexxIT/go2rtc/internal/streams"
	"github.com/AlexxIT/go2rtc/pkg/xiaomi/miss"
	"github.com/AlexxIT/go2rtc/pkg/xiaomi/miss/cs2"
)

var sdkProbeUsed sync.Map

// This operator-only diagnostic cannot enable History, accept arbitrary
// commands, stop a producer, or bypass the process's native camera broker.
func apiXiaomiHistoryProbe(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	peer := net.ParseIP(host)
	key := os.Getenv("ARGUS_HISTORY_KEY")
	if err != nil || peer == nil || !peer.IsLoopback() || key == "" || subtle.ConstantTimeCompare([]byte(key), []byte(r.Header.Get("X-Argus-History-Key"))) != 1 {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	query := r.URL.Query()
	shared := query.Get("mode") == "shared" && os.Getenv("ARGUS_HISTORY_SHARED_PROBE") == "1"
	exactQuery := (len(query) == 1 || shared && len(query) == 2) && len(query["src"]) == 1 && (len(query["mode"]) == 0 || len(query["mode"]) == 1)
	src := query.Get("src")
	allowed := src == "gate"
	for _, camera := range strings.Split(os.Getenv("ARGUS_HISTORY_PROBE_CAMERAS"), ",") {
		if camera != "" && camera == src {
			allowed = true
		}
	}
	if os.Getenv("ARGUS_HISTORY_PROBE") != "1" || r.Method != "POST" || r.ContentLength != 0 || !exactQuery || (!allowed || normalizeHistoryAlias(src) != src) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	stream := streams.Get(src)
	if stream == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	var liveProducer *miss.Producer
	if shared {
		conns := stream.LiveConns()
		if len(conns) != 1 {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]any{"state": "busy", "reason": "Shared probe requires exactly one existing Gate producer"})
			return
		}
		liveProducer, _ = conns[0].(*miss.Producer)
		if liveProducer == nil {
			w.WriteHeader(http.StatusConflict)
			return
		}
	}
	for name := range streams.GetAllSources() {
		if normalizeHistoryAlias(name) == src {
			if s := streams.Get(name); s != nil {
				conns := s.LiveConns()
				if len(conns) == 0 || shared && len(conns) == 1 && conns[0] == liveProducer {
					continue
				}
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(map[string]any{"state": "busy", "reason": "Existing Gate connection is retained"})
				return
			}
		}
	}
	sources := stream.SourceURLs()
	if len(sources) != 1 {
		w.WriteHeader(http.StatusConflict)
		return
	}
	u, err := url.Parse(sources[0])
	if err != nil || u.Scheme != "xiaomi" || !sdkProbeModel(u.Query().Get("model")) {
		w.WriteHeader(http.StatusConflict)
		return
	}
	if _, used := sdkProbeUsed.LoadOrStore(src, true); used {
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]any{"state": "probe_already_used"})
		return
	}
	var client *miss.Client
	if !shared {
		raw := sources[0]
		if u.User != nil {
			raw, err = getCameraURL(u)
		}
		if err != nil {
			_ = json.NewEncoder(w).Encode(map[string]any{"state": "unverified", "probe_stage": "resolve_failed"})
			return
		}
		client, err = miss.NewClient(raw)
		if err != nil {
			_ = json.NewEncoder(w).Encode(map[string]any{"state": "unverified", "probe_stage": "connect_failed"})
			return
		}
		defer client.Close()
	}
	directory, err := os.MkdirTemp("", "argus-sdk-history-probe-")
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	var result *miss.SDKProbeResult
	if shared {
		result, err = liveProducer.ProbeSDKHistoryModel(ctx, directory, u.Query().Get("model"))
	} else {
		result, err = client.ProbeSDKHistoryModel(ctx, directory, u.Query().Get("model"))
	}
	stage := "transport_complete_media_unverified"
	if err != nil {
		switch {
		case errors.Is(err, miss.ErrHistoryBounds):
			stage = "invalid_reply_bounds"
		case errors.Is(err, miss.ErrHistoryCorrelation):
			stage = "uncorrelated_reply"
		case errors.Is(err, cs2.ErrChannelOverflow):
			stage = "reliable_queue_overflow"
		case errors.Is(err, miss.ErrHistoryIncomplete):
			stage = "incomplete_reply"
		default:
			stage = "sdk_or_storage_failure"
		}
	}
	firmware, firmwareState := "", "unavailable"
	if u.User != nil {
		if raw, e := cloudUserRequest(u.User, "/v2/home/device_list_page", "{}"); e == nil {
			firmware = sdkProbeFirmware(raw, u.Query().Get("did"), u.Query().Get("model"))
			if firmware != "" {
				firmwareState = "cloud_reported"
			}
		}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"state": "unverified", "probe_stage": stage, "firmware": firmware, "firmware_state": firmwareState, "result": result})
}

// Restrict metadata to the selected physical camera, never the account's list.
func sdkProbeFirmware(raw []byte, did, model string) string {
	var data struct {
		List []struct {
			Did      string `json:"did"`
			Model    string `json:"model"`
			Firmware string `json:"fw_version"`
			Extra    struct {
				Firmware string `json:"fw_version"`
			} `json:"extra"`
		} `json:"list"`
	}
	if did == "" || model == "" || json.Unmarshal(raw, &data) != nil {
		return ""
	}
	for _, device := range data.List {
		if device.Did != did || device.Model != model {
			continue
		}
		firmware := device.Extra.Firmware
		if firmware == "" {
			firmware = device.Firmware
		}
		if len(firmware) == 0 || len(firmware) > 64 || strings.Trim(firmware, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") != "" {
			return ""
		}
		return firmware
	}
	return ""
}

func sdkProbeModel(model string) bool {
	return model == "chuangmi.camera.021a04" || model == "chuangmi.camera.ipc019" || model == "chuangmi.camera.026c05"
}
