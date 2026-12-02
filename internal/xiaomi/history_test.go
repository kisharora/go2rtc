package xiaomi

import (
	"encoding/json"
	"errors"

	"github.com/AlexxIT/go2rtc/internal/streams"
	"github.com/AlexxIT/go2rtc/pkg/core"
	"net/http/httptest"
	"testing"
	"time"
)

func TestHistoryPrivateBoundaryAndExactOperations(t *testing.T) {
	t.Setenv("ARGUS_HISTORY_KEY", "fixture-private-key")
	_, _ = streams.New("history-fixture")
	for _, tc := range []struct {
		remote, key, path, method string
		code                      int
	}{
		{"192.0.2.1:2000", "fixture-private-key", "/api/xiaomi/history?src=history-fixture&operation=capabilities", "GET", 401},
		{"127.0.0.1:2000", "", "/api/xiaomi/history?src=history-fixture&operation=capabilities", "GET", 401},
		{"127.0.0.1:2000", "fixture-private-key", "/api/xiaomi/history?src=history-fixture&operation=capabilities", "GET", 200},
		{"127.0.0.1:2000", "fixture-private-key", "/api/xiaomi/history?src=history-fixture&operation=arbitrary", "GET", 404},
		{"127.0.0.1:2000", "fixture-private-key", "/api/xiaomi/history?src=history-fixture_sd&operation=capabilities", "GET", 404},
	} {
		r := httptest.NewRequest(tc.method, tc.path, nil)
		r.RemoteAddr = tc.remote
		r.Header.Set("X-Argus-History-Key", tc.key)
		w := httptest.NewRecorder()
		apiXiaomiHistory(w, r)
		if w.Code != tc.code {
			t.Fatalf("%s status=%d", tc.path, w.Code)
		}
		var body map[string]any
		if e := json.Unmarshal(w.Body.Bytes(), &body); e != nil {
			t.Fatal(e)
		}
		if tc.code == 200 && body["state"] != "unverified" {
			t.Fatal("unverified model certified", body)
		}
	}
}
func TestNormalizeHistoryAliases(t *testing.T) {
	for _, a := range []string{"gate", "gate_sd", "gate_auto", "gate_1080", "cs2_gate_sd", "gate_1080_sd"} {
		if normalizeHistoryAlias(a) != "gate" {
			t.Fatal(a)
		}
	}
}

func TestVerifiedCapabilitiesAreSharedAndDoNotOpenMedia(t *testing.T) {
	t.Setenv("ARGUS_HISTORY_KEY", "fixture-private-key")
	const src = "history-verified-fixture"
	// The xiaomi handler is registered by Init, which tests do not run; a
	// fixture handler that is never opened keeps the stream registered.
	if !streams.HasProducer("xiaomi://fixture") {
		streams.HandleFunc("xiaomi", func(string) (core.Producer, error) { return nil, errors.New("fixture never opens") })
	}
	stream, err := streams.New(src, "xiaomi://fixture?model=chuangmi.camera.021a04")
	if err != nil || stream == nil {
		t.Fatalf("fixture stream: %v", err)
	}
	historyMetadataCache.Lock()
	historyMetadataCache.values[src] = historyIdentity{model: "chuangmi.camera.021a04", firmware: "4.3.4_0407", expires: time.Now().Add(time.Minute)}
	historyMetadataCache.Unlock()
	r := httptest.NewRequest("GET", "/api/xiaomi/history?src="+src+"&operation=capabilities", nil)
	r.RemoteAddr = "127.0.0.1:1234"
	r.Header.Set("X-Argus-History-Key", "fixture-private-key")
	w := httptest.NewRecorder()
	apiXiaomiHistory(w, r)
	var result struct {
		State    string          `json:"state"`
		Features map[string]bool `json:"features"`
	}
	if e := json.Unmarshal(w.Body.Bytes(), &result); e != nil || result.State != "supported" || result.Features["exclusive"] || !result.Features["download"] || len(stream.LiveConns()) != 0 {
		t.Fatalf("capabilities=%s err=%v", w.Body.String(), e)
	}
}
