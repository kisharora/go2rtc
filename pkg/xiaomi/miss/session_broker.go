package miss

import (
	"errors"
	"net/url"
	"strings"
	"sync"
)

// ErrCameraBusy prevents a second native peer from evicting a shared producer.
// RTSP consumers of that producer do not acquire another native lease.
var ErrCameraBusy = errors.New("miss: camera busy; release the existing native demand before changing source")

type nativeSessionBroker struct {
	mu     sync.Mutex
	active map[string]bool
}

var cameraSessions = nativeSessionBroker{active: make(map[string]bool)}

func physicalCameraKey(u *url.URL) string {
	if did := u.Query().Get("did"); did != "" {
		return "did:" + did
	}
	if p2p := u.Query().Get("p2p_id"); p2p != "" {
		return "p2p:" + p2p
	}
	// The host is the physical address only for direct sessions. A relay host
	// alone must never alias unrelated cameras; cloud URLs have did/p2p_id.
	return "direct:" + strings.ToLower(u.Hostname()) + ":" + u.Query().Get("model")
}

func (b *nativeSessionBroker) acquire(key string) (func(), error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.active[key] {
		return nil, ErrCameraBusy
	}
	b.active[key] = true
	var once sync.Once
	return func() { once.Do(func() { b.mu.Lock(); delete(b.active, key); b.mu.Unlock() }) }, nil
}
