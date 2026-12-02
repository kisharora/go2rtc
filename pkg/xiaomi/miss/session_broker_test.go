package miss

import (
	"errors"
	"net/url"
	"sync"
	"testing"
)

func TestPhysicalCameraOwnershipIgnoresAliasesAndQuality(t *testing.T) {
	a, _ := url.Parse("xiaomi://relay/?did=42&model=chuangmi.camera.ipc019&subtype=sd")
	b, _ := url.Parse("xiaomi://other-relay/?did=42&model=chuangmi.camera.ipc019&subtype=hd")
	if physicalCameraKey(a) != physicalCameraKey(b) {
		t.Fatal("quality/relay split a physical camera")
	}
	broker := nativeSessionBroker{active: map[string]bool{}}
	release, err := broker.acquire(physicalCameraKey(a))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = broker.acquire(physicalCameraKey(b)); !errors.Is(err, ErrCameraBusy) {
		t.Fatal("competing peer admitted")
	}
	release()
	release()
	next, err := broker.acquire(physicalCameraKey(b))
	if err != nil {
		t.Fatal("release blocked reconnect", err)
	}
	next()
}

func TestNativeBrokerHasSingleOwnerUnderConcurrentDial(t *testing.T) {
	broker := nativeSessionBroker{active: map[string]bool{}}
	var wg sync.WaitGroup
	releases := make(chan func(), 32)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, e := broker.acquire("one")
			if e == nil {
				releases <- r
			}
		}()
	}
	wg.Wait()
	close(releases)
	if len(releases) != 1 {
		t.Fatalf("owners=%d", len(releases))
	}
	for release := range releases {
		release()
	}
}

func TestDifferentCamerasDoNotBlockOneAnother(t *testing.T) {
	broker := nativeSessionBroker{active: map[string]bool{}}
	a, e := broker.acquire("one")
	if e != nil {
		t.Fatal(e)
	}
	defer a()
	b, e := broker.acquire("two")
	if e != nil {
		t.Fatal(e)
	}
	b()
}

func TestClientCloseReleasesOwnershipOnlyAfterTransportClose(t *testing.T) {
	conn := &stopTestConn{version: "CS2"}
	released := false
	c := &Client{Conn: conn, releaseNative: func() {
		if conn.closes != 1 {
			t.Fatal("released before transport close")
		}
		released = true
	}}
	if e := c.Close(); e != nil {
		t.Fatal(e)
	}
	_ = c.Close()
	if !released || conn.closes != 1 {
		t.Fatal("close ownership did not complete exactly once")
	}
}
