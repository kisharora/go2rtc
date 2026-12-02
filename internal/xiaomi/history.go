package xiaomi

import (
	"crypto/subtle"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"strings"

	"github.com/AlexxIT/go2rtc/internal/streams"
	"github.com/AlexxIT/go2rtc/pkg/xiaomi/miss"
)

// History is a private loopback contract used by the authenticated Argus API.
// It does not expose camera URLs, keys, or arbitrary control opcodes.
func apiXiaomiHistory(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	peer := net.ParseIP(host)
	key := os.Getenv("ARGUS_HISTORY_KEY")
	if err != nil || peer == nil || !peer.IsLoopback() || key == "" || subtle.ConstantTimeCompare([]byte(key), []byte(r.Header.Get("X-Argus-History-Key"))) != 1 {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{"api_version": 1, "state": "unauthorized", "retryable": false})
		return
	}
	q := r.URL.Query()
	src, operation := q.Get("src"), q.Get("operation")
	base := normalizeHistoryAlias(src)
	result := map[string]any{"api_version": 1, "camera_id": src, "state": "unverified", "retryable": false,
		"reason": "Catalogue and complete-file retrieval are not verified for this model and firmware",
		"model":  "", "firmware": nil,
		"features": map[string]bool{"timeline": false, "download": false, "http_range": false, "preview": false, "exclusive": true},
		"clock":    map[string]any{"offset_ms": nil, "confidence": "unknown"}}
	stream := streams.Get(base)
	if stream == nil || base != src {
		result["state"], result["reason"] = "not_found", "Unknown physical camera"
		w.WriteHeader(http.StatusNotFound)
	} else if len(q) != 2 || len(q["src"]) != 1 || len(q["operation"]) != 1 || (operation != "capabilities" && operation != "timeline" && operation != "events" && operation != "download") || (operation == "capabilities" && r.Method != "GET") || (operation != "capabilities" && r.Method != "POST") {
		result["state"], result["reason"] = "not_found", "Unknown History operation or method"
		w.WriteHeader(http.StatusNotFound)
	} else {
		identity := historyIdentityFor(src, stream)
		result["model"] = identity.model
		if identity.firmware != "" {
			result["firmware"] = identity.firmware
		}
		if miss.HistoryVerified(identity.model, identity.firmware) {
			if operation != "capabilities" {
				serveSharedHistory(w, r, src, operation, stream, identity)
				return
			}
			result["state"], result["reason"] = "supported", nil
			result["features"] = map[string]bool{"timeline": true, "download": true, "http_range": true, "preview": false, "exclusive": false}
		}

	}
	_ = json.NewEncoder(w).Encode(result)
}

func normalizeHistoryAlias(src string) string {
	src = strings.TrimPrefix(src, "cs2_")
	for {
		found := false
		for _, suffix := range []string{"_1080", "_auto", "_main", "_sd"} {
			if strings.HasSuffix(src, suffix) {
				src = strings.TrimSuffix(src, suffix)
				found = true
				break
			}
		}
		if !found {
			return src
		}
	}
}
