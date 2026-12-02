package xiaomi

import (
	"net/http/httptest"
	"testing"
)

func TestSDKProbePrivateBoundary(t *testing.T) {
	t.Setenv("ARGUS_HISTORY_KEY", "fixture-private-key")
	t.Setenv("ARGUS_HISTORY_PROBE", "1")
	for _, tc := range []struct {
		remote, key, path, method string
		code                      int
	}{
		{"192.0.2.1:2000", "fixture-private-key", "/api/xiaomi/history/probe?src=gate", "POST", 401},
		{"127.0.0.1:2000", "", "/api/xiaomi/history/probe?src=gate", "POST", 401},
		{"127.0.0.1:2000", "fixture-private-key", "/api/xiaomi/history/probe?src=cam1", "POST", 404},
		{"127.0.0.1:2000", "fixture-private-key", "/api/xiaomi/history/probe?src=gate&command=1", "POST", 404},
		{"127.0.0.1:2000", "fixture-private-key", "/api/xiaomi/history/probe?src=gate&mode=shared", "POST", 404},
		{"127.0.0.1:2000", "fixture-private-key", "/api/xiaomi/history/probe?src=gate", "GET", 404},
	} {
		r := httptest.NewRequest(tc.method, tc.path, nil)
		r.RemoteAddr = tc.remote
		r.Header.Set("X-Argus-History-Key", tc.key)
		w := httptest.NewRecorder()
		apiXiaomiHistoryProbe(w, r)
		if w.Code != tc.code {
			t.Fatalf("%s status=%d expected=%d", tc.path, w.Code, tc.code)
		}
	}
	t.Setenv("ARGUS_HISTORY_PROBE", "")
	r := httptest.NewRequest("POST", "/api/xiaomi/history/probe?src=gate", nil)
	r.RemoteAddr = "127.0.0.1:2000"
	r.Header.Set("X-Argus-History-Key", "fixture-private-key")
	w := httptest.NewRecorder()
	apiXiaomiHistoryProbe(w, r)
	if w.Code != 404 {
		t.Fatal("probe enabled without opt-in")
	}
}

func TestSDKProbeFirmwareIsBoundToExactDevice(t *testing.T) {
	raw := []byte(`{"list":[{"did":"fixture-other","model":"chuangmi.camera.021a04","extra":{"fw_version":"wrong"}},{"did":"fixture-gate","model":"chuangmi.camera.021a04","extra":{"fw_version":"4.0.9_0451"}}]}`)
	if got := sdkProbeFirmware(raw, "fixture-gate", "chuangmi.camera.021a04"); got != "4.0.9_0451" {
		t.Fatalf("firmware=%q", got)
	}
	if got := sdkProbeFirmware(raw, "fixture-gate", "other.model"); got != "" {
		t.Fatal("cross-model firmware accepted")
	}
	if got := sdkProbeFirmware(raw, "", "chuangmi.camera.021a04"); got != "" {
		t.Fatal("missing identity accepted")
	}
	if got := sdkProbeFirmware([]byte(`{"list":[{"did":"fixture-gate","model":"m","fw_version":"a/b"}]}`), "fixture-gate", "m"); got != "" {
		t.Fatal("unbounded metadata accepted")
	}
}
