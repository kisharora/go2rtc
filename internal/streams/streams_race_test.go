package streams

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AlexxIT/go2rtc/pkg/core"
	"github.com/pion/rtp"
)

type raceTestProducer struct {
	core.Connection
	stopped atomic.Int32
	onStop  func()
}

func (p *raceTestProducer) Start() error { return nil }
func (p *raceTestProducer) Stop() error {
	p.stopped.Add(1)
	if p.onStop != nil {
		p.onStop()
	}
	return nil
}

func TestStreamsConcurrentRegistryAndMarshaling(t *testing.T) {
	HandleFunc("race", func(raw string) (core.Producer, error) {
		return &raceTestProducer{
			Connection: core.Connection{
				ID:         core.NewID(),
				FormatName: "race",
				URL:        raw,
			},
		}, nil
	})
	defer delete(handlers, "race")

	s, err := New("race_stream", "race://cam1")
	if err != nil {
		t.Fatal(err)
	}
	defer Delete("race_stream")

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				prod := &raceTestProducer{Connection: core.Connection{ID: core.NewID()}}
				s.AddProducer(prod)
				_ = s.Sources()
				_ = s.SourceURLs()
				_ = s.LiveConns()
				_, _ = json.Marshal(s)
				_ = AppendDOT(nil, s)
				s.RemoveProducer(prod)

				name := "tmp_race_stream"
				_, _ = New(name, "race://cam2")
				req := httptest.NewRequest(http.MethodGet, "/api/streams", nil)
				apiStreams(httptest.NewRecorder(), req)
				dotReq := httptest.NewRequest(http.MethodGet, "/api/streams.dot?src=race_stream", nil)
				apiStreamsDOT(httptest.NewRecorder(), dotReq)
				Delete(name)
			}
		}(g)
	}
	wg.Wait()
}

func TestProducerDialCoalescesConcurrentCallersWithoutBlockingStatus(t *testing.T) {
	var dials atomic.Int32
	dialStarted := make(chan struct{})
	releaseDial := make(chan struct{})
	HandleFunc("coalesce", func(raw string) (core.Producer, error) {
		if dials.Add(1) == 1 {
			close(dialStarted)
			<-releaseDial
		}
		codec := &core.Codec{Name: core.CodecH264, PayloadType: 96, ClockRate: 90000}
		media := &core.Media{Kind: core.KindVideo, Direction: core.DirectionRecvonly, Codecs: []*core.Codec{codec}}
		return &raceTestProducer{
			Connection: core.Connection{
				ID:         core.NewID(),
				FormatName: "coalesce",
				URL:        raw,
				Medias:     []*core.Media{media},
			},
		}, nil
	})
	defer delete(handlers, "coalesce")

	s, err := New("coalesce_cam", "coalesce://cam")
	if err != nil {
		t.Fatal(err)
	}
	defer Delete("coalesce_cam")

	prod := s.producers[0]
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- prod.Dial()
		}()
	}

	<-dialStarted
	// Status serialization must return immediately without waiting on slow network dial.
	doneMarshal := make(chan error, 1)
	go func() {
		_, err := json.Marshal(s)
		doneMarshal <- err
	}()
	select {
	case err := <-doneMarshal:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(250 * time.Millisecond):
		t.Fatal("MarshalJSON blocked on in-flight Dial")
	}

	close(releaseDial)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if dials.Load() != 1 {
		t.Fatalf("dials = %d, want 1 coalesced dial", dials.Load())
	}
}

func TestStreamRotateConnMovesReceiversWithoutStoppingConsumers(t *testing.T) {
	var gen atomic.Int32
	var created []*raceTestProducer
	var mu sync.Mutex
	HandleFunc("rot", func(raw string) (core.Producer, error) {
		n := gen.Add(1)
		codec := &core.Codec{Name: core.CodecH264, PayloadType: 96, ClockRate: 90000}
		media := &core.Media{Kind: core.KindVideo, Direction: core.DirectionRecvonly, Codecs: []*core.Codec{codec}}
		recv := core.NewReceiver(media, codec)
		p := &raceTestProducer{
			Connection: core.Connection{
				ID:         uint32(n),
				FormatName: "rot",
				URL:        raw,
				Medias:     []*core.Media{media},
				Receivers:  []*core.Receiver{recv},
			},
		}
		mu.Lock()
		created = append(created, p)
		mu.Unlock()
		return p, nil
	})
	defer delete(handlers, "rot")

	s, err := New("rot_cam", "rot://cam")
	if err != nil {
		t.Fatal(err)
	}
	defer Delete("rot_cam")

	prod := s.producers[0]
	if err := prod.Dial(); err != nil {
		t.Fatal(err)
	}
	oldConn := prod.snapshotConn()
	medias := prod.GetMedias()
	recv, err := prod.GetTrack(medias[0], medias[0].Codecs[0])
	if err != nil {
		t.Fatal(err)
	}
	gotPkt := make(chan uint32, 2)
	sender := core.NewSender(medias[0], medias[0].Codecs[0])
	sender.Handler = func(pkt *core.Packet) {
		gotPkt <- pkt.Timestamp
	}
	sender.HandleRTP(recv)
	defer sender.Close()

	if err := s.RotateConn(oldConn); err != nil {
		t.Fatal(err)
	}
	if created[0].stopped.Load() != 1 {
		t.Fatalf("old conn stop count = %d, want 1", created[0].stopped.Load())
	}
	newConn := prod.snapshotConn()
	if newConn == nil || newConn == oldConn {
		t.Fatalf("expected rotated connection, got %v", newConn)
	}
	created[1].Receivers[0].WriteRTP(&core.Packet{Header: rtp.Header{Timestamp: 4242}})
	select {
	case ts := <-gotPkt:
		if ts != 4242 {
			t.Fatalf("got ts=%d, want 4242", ts)
		}
	case <-time.After(time.Second):
		t.Fatal("downstream consumer did not receive packets from rotated producer")
	}
}

func TestReconnectSerializesWithStopAndDialNeverRunningConcurrentLeases(t *testing.T) {
	var leaseHeld atomic.Bool
	var overlap atomic.Bool
	dialEntered := make(chan struct{})
	releaseDial := make(chan struct{})
	var dialCount atomic.Int32

	HandleFunc("reconn", func(raw string) (core.Producer, error) {
		n := dialCount.Add(1)
		if !leaseHeld.CompareAndSwap(false, true) {
			overlap.Store(true)
			return nil, errors.New("camera busy")
		}
		if n == 2 {
			close(dialEntered)
			<-releaseDial
		}
		codec := &core.Codec{Name: core.CodecH264, PayloadType: 96, ClockRate: 90000}
		media := &core.Media{Kind: core.KindVideo, Direction: core.DirectionRecvonly, Codecs: []*core.Codec{codec}}
		return &raceTestProducer{
			Connection: core.Connection{
				ID:         uint32(n),
				FormatName: "reconn",
				URL:        raw,
				Medias:     []*core.Media{media},
			},
			onStop: func() {
				leaseHeld.Store(false)
			},
		}, nil
	})
	defer delete(handlers, "reconn")

	s, err := New("reconn_cam", "reconn://cam")
	if err != nil {
		t.Fatal(err)
	}
	defer Delete("reconn_cam")

	prod := s.producers[0]
	if err := prod.Dial(); err != nil {
		t.Fatal(err)
	}
	prod.mu.Lock()
	prod.state = stateStart
	prod.workerID = 1
	prod.mu.Unlock()

	go prod.reconnect(1, 0)
	<-dialEntered

	// While reconnect is stuck inside GetProducer, simulate stopLocked followed by concurrent Dial().
	prod.stop()
	dialErr := make(chan error, 1)
	go func() {
		dialErr <- prod.Dial()
	}()

	time.Sleep(50 * time.Millisecond)
	close(releaseDial)

	select {
	case err := <-dialErr:
		if err != nil {
			t.Fatalf("Dial failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Dial timed out waiting for abandoned reconnect")
	}
	if overlap.Load() {
		t.Fatal("concurrent native camera leases overlapped during reconnect -> stop -> Dial")
	}
}
