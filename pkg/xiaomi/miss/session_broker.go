package miss

import (
	"errors"
	"net/url"
	"strings"
	"sync"
)

// ErrCameraBusy prevents a second native peer from evicting a shared producer
// on the same stream tier. RTSP consumers of that producer do not acquire
// another native lease.
var ErrCameraBusy = errors.New("miss: camera busy; release the existing native demand before changing source")

type nativeSessionBroker struct {
	mu     sync.Mutex
	active map[string]bool
}

var cameraSessions = nativeSessionBroker{active: make(map[string]bool)}

// cs2StreamClass splits CS2 ownership into "main" (hd/auto/upgrade) and "sd"
// (native 360p) per channel so both streams can run concurrently from the same
// physical camera while duplicate aliases on the same tier still share one owner.
func cs2StreamClass(q url.Values) string {
	sub := strings.ToLower(strings.TrimSpace(q.Get("subtype")))
	class := "main"
	if sub == "sd" || sub == "1" {
		class = "sd"
	}
	if ch := strings.TrimSpace(q.Get("channel")); ch != "" && ch != "0" {
		class += ":ch" + ch
	}
	return class
}

func physicalCameraKey(u *url.URL) string {
	q := u.Query()
	var base string
	switch {
	case q.Get("did") != "":
		base = "did:" + q.Get("did")
	case q.Get("p2p_id") != "":
		base = "p2p:" + q.Get("p2p_id")
	default:
		// The host is the physical address only for direct sessions. A relay host
		// alone must never alias unrelated cameras; cloud URLs have did/p2p_id.
		base = "direct:" + strings.ToLower(u.Hostname()) + ":" + q.Get("model")
	}
	if strings.EqualFold(q.Get("vendor"), "cs2") {
		return base + ":" + cs2StreamClass(q)
	}
	return base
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
