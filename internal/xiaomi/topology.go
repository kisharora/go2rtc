package xiaomi

import (
	"encoding/json"
	"net"
	"net/http"
	"strings"

	"github.com/AlexxIT/go2rtc/internal/streams"
)

// apiXiaomiTopology exposes only loopback configuration facts. No camera is
// opened and no source URL, credential, or inferred playback health is returned.
func apiXiaomiTopology(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	peer := net.ParseIP(host)
	if err != nil || peer == nil || !peer.IsLoopback() {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if r.Method != "GET" || len(r.URL.Query()) != 0 {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	all := streams.GetAllSources()
	cameras := map[string]any{}
	for name, baseSources := range all {
		if normalizeHistoryAlias(name) != name {
			continue
		}
		native := len(baseSources) > 0
		for _, source := range baseSources {
			native = native && strings.HasPrefix(source, "xiaomi://")
		}
		if !native {
			continue
		}
		alias := name + "_sd"
		cameras[name] = map[string]any{"substream_shared_source": sharedSDSource(name, all[alias]), "substream_alias": alias}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"api_version": 1, "cameras": cameras})
}

// This intentionally recognizes a narrow generated profile. In particular,
// arbitrary input/raw overrides cannot be certified from an alias's name.
func sharedSDSource(base string, sources []string) bool {
	if len(sources) == 0 {
		return false
	}
	for _, raw := range sources {
		fields := strings.Split(raw, "#")
		if fields[0] != "ffmpeg:"+base {
			return false
		}
		video := false
		for _, field := range fields[1:] {
			pair := strings.SplitN(field, "=", 2)
			if len(pair) != 2 {
				return false
			}
			switch pair[0] {
			case "video":
				if pair[1] != "h264" {
					return false
				}
				video = true
			case "audio":
				if pair[1] != "copy" {
					return false
				}
			case "width":
				if pair[1] != "640" {
					return false
				}
			case "height":
				if pair[1] != "360" {
					return false
				}
			case "raw":
				if pair[1] != "-r 10 -g 20 -threads 1" {
					return false
				}
			default:
				return false
			}
		}
		if !video {
			return false
		}
	}
	return true
}
