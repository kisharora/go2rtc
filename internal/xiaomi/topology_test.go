package xiaomi

import (
	"net/http/httptest"
	"testing"
)

func TestSharedSDRequiresSameBaseProducerAndBoundedProfile(t *testing.T) {
	for _, tc := range []struct {
		sources []string
		want    bool
	}{
		{[]string{"ffmpeg:gate#video=h264#audio=copy#width=640#height=360#raw=-r 10 -g 20 -threads 1"}, true},
		{[]string{"ffmpeg:gate#video=h264#width=640#height=360"}, true},
		{nil, false},
		{[]string{"xiaomi://fixture?subtype=sd"}, false},
		{[]string{"ffmpeg:other#video=h264"}, false},
		{[]string{"ffmpeg:gate#video=h264#input=rtsp://elsewhere"}, false},
		{[]string{"ffmpeg:gate#video=h264#raw=-i rtsp://elsewhere"}, false},
		{[]string{"ffmpeg:gate#audio=copy"}, false},
		{[]string{"ffmpeg:gate#video=h264", "xiaomi://fixture?subtype=sd"}, false},
	} {
		if got := sharedSDSource("gate", tc.sources); got != tc.want {
			t.Fatalf("sources=%q got=%v", tc.sources, got)
		}
	}
}
func TestTopologyLoopbackReadOnlyBoundary(t *testing.T) {
	for _, tc := range []struct {
		remote, method, path string
		code                 int
	}{
		{"192.0.2.1:2000", "GET", "/api/xiaomi/topology", 403},
		{"127.0.0.1:2000", "POST", "/api/xiaomi/topology", 404},
		{"127.0.0.1:2000", "GET", "/api/xiaomi/topology?src=gate", 404},
		{"127.0.0.1:2000", "GET", "/api/xiaomi/topology", 200},
	} {
		r := httptest.NewRequest(tc.method, tc.path, nil)
		r.RemoteAddr = tc.remote
		w := httptest.NewRecorder()
		apiXiaomiTopology(w, r)
		if w.Code != tc.code {
			t.Fatalf("%s %s %s status=%d", tc.remote, tc.method, tc.path, w.Code)
		}
	}
}
