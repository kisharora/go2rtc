package streams

import (
	"encoding/json"
	"sync"
	"sync/atomic"

	"github.com/AlexxIT/go2rtc/pkg/core"
)

type Stream struct {
	producers []*Producer
	consumers []core.Consumer
	mu        sync.Mutex
	pending   atomic.Int32
}

func NewStream(source any) *Stream {
	switch source := source.(type) {
	case string:
		return &Stream{
			producers: []*Producer{NewProducer(source)},
		}
	case []string:
		s := new(Stream)
		for _, str := range source {
			s.producers = append(s.producers, NewProducer(str))
		}
		return s
	case []any:
		s := new(Stream)
		for _, src := range source {
			str, ok := src.(string)
			if !ok {
				log.Error().Msgf("[stream] NewStream: Expected string, got %v", src)
				continue
			}
			s.producers = append(s.producers, NewProducer(str))
		}
		return s
	case map[string]any:
		return NewStream(source["url"])
	case nil:
		return new(Stream)
	default:
		panic(core.Caller())
	}
}

func (s *Stream) snapshot() ([]*Producer, []core.Consumer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*Producer(nil), s.producers...), append([]core.Consumer(nil), s.consumers...)
}

func (s *Stream) Sources() []string {
	producers, _ := s.snapshot()
	sources := make([]string, 0, len(producers))
	for _, prod := range producers {
		sources = append(sources, prod.sourceURL())
	}
	return sources
}

func (s *Stream) SetSource(source string) {
	producers, _ := s.snapshot()
	for _, prod := range producers {
		prod.SetSource(source)
	}
}

func (s *Stream) RemoveConsumer(cons core.Consumer) {
	_ = cons.Stop()

	s.mu.Lock()
	for i, consumer := range s.consumers {
		if consumer == cons {
			s.consumers = append(s.consumers[:i], s.consumers[i+1:]...)
			break
		}
	}
	s.mu.Unlock()

	s.stopProducers()
}

func (s *Stream) AddProducer(prod core.Producer) {
	producer := &Producer{conn: prod, state: stateExternal, url: "external"}
	s.mu.Lock()
	s.producers = append(s.producers, producer)
	s.mu.Unlock()
}

func (s *Stream) RemoveProducer(prod core.Producer) {
	s.mu.Lock()
	for i, producer := range s.producers {
		if producer.conn == prod {
			s.producers = append(s.producers[:i], s.producers[i+1:]...)
			break
		}
	}
	s.mu.Unlock()
}

func (s *Stream) stopProducers() {
	if s.pending.Load() > 0 {
		log.Trace().Msg("[streams] skip stop pending producer")
		return
	}

	producers, _ := s.snapshot()
	for _, producer := range producers {
		producer.stopIfUnused()
	}
}

func (s *Stream) MarshalJSON() ([]byte, error) {
	producers, consumers := s.snapshot()
	var info = struct {
		Producers []*Producer     `json:"producers"`
		Consumers []core.Consumer `json:"consumers"`
	}{
		Producers: producers,
		Consumers: consumers,
	}
	return json.Marshal(info)
}

// LiveConns returns the running producer connections of this stream.
func (s *Stream) LiveConns() []core.Producer {
	producers, _ := s.snapshot()
	var out []core.Producer
	for _, p := range producers {
		if conn := p.snapshotConn(); conn != nil {
			out = append(out, conn)
		}
	}
	return out
}

// RotateConn closes and replaces the matching producer connection synchronously
// while preserving downstream consumer track attachments.
func (s *Stream) RotateConn(target core.Producer) error {
	if target == nil {
		return nil
	}
	producers, _ := s.snapshot()
	for _, p := range producers {
		if p.snapshotConn() == target {
			return p.rotateConn(target)
		}
	}
	return nil
}

// SourceURLs returns the configured source URLs of this stream.
func (s *Stream) SourceURLs() []string {
	producers, _ := s.snapshot()
	var out []string
	for _, p := range producers {
		out = append(out, p.sourceURL())
	}
	return out
}
