package xiaomi

import (
	"errors"
	sdk "github.com/AlexxIT/go2rtc/pkg/xiaomi"
	"net"
	"net/http"
	"testing"
)

type failedTransport struct{ calls, closed int }

func (t *failedTransport) RoundTrip(*http.Request) (*http.Response, error) {
	t.calls++
	return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("test disconnect")}
}
func (t *failedTransport) CloseIdleConnections() { t.closed++ }
func TestCloudTransportFailureRetiresCacheWithoutReplayingRequest(t *testing.T) {
	originalTransport := http.DefaultTransport
	previous := clouds
	defer func() { http.DefaultTransport = originalTransport; clouds = previous }()
	transport := &failedTransport{}
	http.DefaultTransport = transport
	c := sdk.NewCloud("test")
	clouds = map[string]*sdk.Cloud{"test": c}
	_, err := cloudRequest("test", "i2", "/v2/device/miss_get_vendor", "{}")
	if err == nil || transport.calls != 1 || transport.closed != 1 || clouds["test"] != nil {
		t.Fatalf("err=%v calls=%d closes=%d retained=%v", err, transport.calls, transport.closed, clouds["test"] != nil)
	}
}
func TestStaleCloudFailureDoesNotEvictReplacement(t *testing.T) {
	previous := clouds
	defer func() { clouds = previous }()
	old, newer := sdk.NewCloud("test"), sdk.NewCloud("test")
	defer newer.Close()
	clouds = map[string]*sdk.Cloud{"test": newer}
	if retireCloud("test", old) || clouds["test"] != newer {
		t.Fatal("stale failure evicted the replacement")
	}
}
