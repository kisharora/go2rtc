package miss

import (
	"errors"
	"net/url"
	"sync"
	"testing"
)

func TestPhysicalCameraOwnershipIgnoresAliasesAndQualityOnLegacy(t *testing.T) {
	a, _ := url.Parse("xiaomi://relay/?did=42&model=chuangmi.camera.ipc019&vendor=tutk&subtype=sd")
	b, _ := url.Parse("xiaomi://other-relay/?did=42&model=chuangmi.camera.ipc019&vendor=tutk&subtype=hd")
	if physicalCameraKey(a) != physicalCameraKey(b) {
		t.Fatal("quality/relay split a legacy physical camera")
	}
	broker := nativeSessionBroker{active: map[string]bool{}}
	release, err := broker.acquire(physicalCameraKey(a))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = broker.acquire(physicalCameraKey(b)); !errors.Is(err, ErrCameraBusy) {
		t.Fatal("competing legacy peer admitted")
	}
	release()
	release()
	next, err := broker.acquire(physicalCameraKey(b))
	if err != nil {
		t.Fatal("release blocked reconnect", err)
	}
	next()
}

func TestCS2AllowsConcurrentHDAndSDWhileBlockingDuplicateTier(t *testing.T) {
	hd, _ := url.Parse("xiaomi://relay/?did=42&model=chuangmi.camera.021a04&vendor=cs2&subtype=hd")
	sd, _ := url.Parse("xiaomi://other-relay/?did=42&model=chuangmi.camera.021a04&vendor=cs2&subtype=sd")
	sdNum, _ := url.Parse("xiaomi://relay/?did=42&model=chuangmi.camera.021a04&vendor=cs2&subtype=1")
	upgrade, _ := url.Parse("xiaomi://relay/?did=42&model=chuangmi.camera.021a04&vendor=cs2&subtype=upgrade")
	ch2, _ := url.Parse("xiaomi://relay/?did=42&model=chuangmi.camera.021a04&vendor=cs2&subtype=sd&channel=2")

	if physicalCameraKey(hd) == physicalCameraKey(sd) {
		t.Fatal("cs2 hd and sd should hold independent stream slots")
	}
	if physicalCameraKey(hd) != physicalCameraKey(upgrade) {
		t.Fatal("cs2 upgrade must share main ownership with hd")
	}
	if physicalCameraKey(sd) != physicalCameraKey(sdNum) {
		t.Fatal("cs2 numeric subtype=1 must share ownership with subtype=sd")
	}
	if physicalCameraKey(sd) == physicalCameraKey(ch2) {
		t.Fatal("channel=2 should not collide with channel=0")
	}

	broker := nativeSessionBroker{active: map[string]bool{}}
	relHD, err := broker.acquire(physicalCameraKey(hd))
	if err != nil {
		t.Fatal(err)
	}
	defer relHD()

	relSD, err := broker.acquire(physicalCameraKey(sd))
	if err != nil {
		t.Fatalf("concurrent cs2 sd blocked by hd: %v", err)
	}
	defer relSD()

	if _, err := broker.acquire(physicalCameraKey(upgrade)); !errors.Is(err, ErrCameraBusy) {
		t.Fatal("duplicate cs2 main tier admitted")
	}
	if _, err := broker.acquire(physicalCameraKey(sdNum)); !errors.Is(err, ErrCameraBusy) {
		t.Fatal("duplicate cs2 sd tier admitted")
	}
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
