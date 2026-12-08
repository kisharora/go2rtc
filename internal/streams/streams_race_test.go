package streams

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/AlexxIT/go2rtc/pkg/core"
)

type raceTestProducer struct {
	core.Connection
}

func (p *raceTestProducer) Start() error { return nil }
func (p *raceTestProducer) Stop() error  { return nil }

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
