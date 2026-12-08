package streams

import (
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/AlexxIT/go2rtc/pkg/core"
)

type state byte

const (
	stateNone state = iota
	stateMedias
	stateTracks
	stateStart
	stateExternal
	stateInternal
)

type dialAttempt struct {
	done chan struct{}
	err  error
}

type Producer struct {
	core.Listener

	url      string
	template string

	conn      core.Producer
	receivers []*core.Receiver
	senders   []*core.Receiver

	state    state
	mu       sync.Mutex
	workerID int
	dialing  *dialAttempt
}

const SourceTemplate = "{input}"

func NewProducer(source string) *Producer {
	if strings.Contains(source, SourceTemplate) {
		return &Producer{template: source}
	}

	return &Producer{url: source}
}

func (p *Producer) SetSource(s string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.template == "" {
		p.url = s
	} else {
		p.url = strings.Replace(p.template, SourceTemplate, s, 1)
	}
}

func (p *Producer) sourceURL() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.url
}

func (p *Producer) snapshotConn() core.Producer {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.conn
}

func (p *Producer) snapshotStateConn() (state, core.Producer, string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.state, p.conn, p.url
}

func (p *Producer) Dial() error {
	for {
		p.mu.Lock()
		if p.state != stateNone {
			p.mu.Unlock()
			return nil
		}
		if attempt := p.dialing; attempt != nil {
			p.mu.Unlock()
			<-attempt.done
			if attempt.err != nil {
				return attempt.err
			}
			continue
		}
		attempt := &dialAttempt{done: make(chan struct{})}
		p.dialing = attempt
		rawURL := p.url
		workerGen := p.workerID
		p.mu.Unlock()

		conn, err := GetProducer(rawURL)

		p.mu.Lock()
		if p.dialing == attempt {
			p.dialing = nil
		}
		if err != nil {
			attempt.err = err
			close(attempt.done)
			p.mu.Unlock()
			return err
		}
		if p.state != stateNone || p.workerID != workerGen {
			close(attempt.done)
			p.mu.Unlock()
			_ = conn.Stop()
			if p.workerID != workerGen {
				return errors.New("streams: dial cancelled")
			}
			continue
		}
		p.conn = conn
		p.state = stateMedias
		close(attempt.done)
		p.mu.Unlock()
		return nil
	}
}

func (p *Producer) GetMedias() []*core.Media {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.conn == nil {
		return nil
	}

	return p.conn.GetMedias()
}

func (p *Producer) GetTrack(media *core.Media, codec *core.Codec) (*core.Receiver, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.state == stateNone {
		return nil, errors.New("get track from none state")
	}

	for _, track := range p.receivers {
		if track.Codec == codec {
			return track, nil
		}
	}

	track, err := p.conn.GetTrack(media, codec)
	if err != nil {
		return nil, err
	}

	p.receivers = append(p.receivers, track)

	if p.state == stateMedias {
		p.state = stateTracks
	}

	return track, nil
}

func (p *Producer) AddTrack(media *core.Media, codec *core.Codec, track *core.Receiver) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.state == stateNone {
		return errors.New("add track from none state")
	}

	if err := p.conn.(core.Consumer).AddTrack(media, codec, track); err != nil {
		return err
	}

	p.senders = append(p.senders, track)

	if p.state == stateMedias {
		p.state = stateTracks
	}

	return nil
}

func (p *Producer) MarshalJSON() ([]byte, error) {
	p.mu.Lock()
	conn := p.conn
	rawURL := p.url
	p.mu.Unlock()

	if conn != nil {
		return json.Marshal(conn)
	}
	info := map[string]string{"url": rawURL}
	return json.Marshal(info)
}

// internals

func (p *Producer) start() {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.state != stateTracks {
		return
	}

	log.Debug().Msgf("[streams] start producer url=%s", p.url)

	p.state = stateStart
	p.workerID++

	go p.worker(p.conn, p.workerID)
}

func (p *Producer) worker(conn core.Producer, workerID int) {
	if err := conn.Start(); err != nil {
		p.mu.Lock()
		closed := p.workerID != workerID
		rawURL := p.url
		p.mu.Unlock()

		if closed {
			return
		}

		log.Warn().Err(err).Str("url", rawURL).Caller().Send()
	}

	p.reconnect(workerID, 0)
}

func (p *Producer) reconnect(workerID, retry int) {
	p.mu.Lock()
	for {
		if p.workerID != workerID || p.state == stateNone {
			url := p.url
			p.mu.Unlock()
			log.Trace().Msgf("[streams] stop reconnect url=%s", url)
			return
		}
		if p.dialing != nil {
			ch := p.dialing.done
			p.mu.Unlock()
			<-ch
			p.mu.Lock()
			continue
		}
		break
	}
	attempt := &dialAttempt{done: make(chan struct{})}
	p.dialing = attempt
	oldConn := p.conn
	p.conn = nil
	rawURL := p.url
	p.mu.Unlock()

	// Release the stale native camera session before redialing so single-tier
	// brokers (e.g. Xiaomi CS2) cannot reject replacement dials with ErrCameraBusy.
	if oldConn != nil {
		_ = oldConn.Stop()
	}

	log.Debug().Msgf("[streams] retry=%d to url=%s", retry, rawURL)

	conn, err := GetProducer(rawURL)
	if err != nil {
		log.Debug().Msgf("[streams] producer=%s", err)

		p.mu.Lock()
		if p.dialing == attempt {
			p.dialing = nil
		}
		stopped := p.workerID != workerID || p.state == stateNone
		attempt.err = err
		close(attempt.done)
		p.mu.Unlock()
		if stopped {
			return
		}

		timeout := time.Minute
		if retry < 5 {
			timeout = time.Second
		} else if retry < 10 {
			timeout = time.Second * 5
		} else if retry < 20 {
			timeout = time.Second * 10
		}

		time.AfterFunc(timeout, func() {
			p.reconnect(workerID, retry+1)
		})
		return
	}

	p.mu.Lock()
	if p.workerID != workerID || p.state == stateNone {
		p.mu.Unlock()
		// Release the native camera session before waking any Dial() caller waiting
		// on attempt.done so its replacement dial never hits ErrCameraBusy.
		_ = conn.Stop()
		p.mu.Lock()
		if p.dialing == attempt {
			p.dialing = nil
		}
		close(attempt.done)
		p.mu.Unlock()
		return
	}

	for _, media := range conn.GetMedias() {
		switch media.Direction {
		case core.DirectionRecvonly:
			for i, receiver := range p.receivers {
				codec := media.MatchCodec(receiver.Codec)
				if codec == nil {
					continue
				}

				track, err := conn.GetTrack(media, codec)
				if err != nil {
					continue
				}

				receiver.Replace(track)
				p.receivers[i] = track
				break
			}

		case core.DirectionSendonly:
			for _, sender := range p.senders {
				codec := media.MatchCodec(sender.Codec)
				if codec == nil {
					continue
				}

				_ = conn.(core.Consumer).AddTrack(media, codec, sender)
			}
		}
	}

	p.conn = conn
	if p.dialing == attempt {
		p.dialing = nil
	}
	close(attempt.done)
	p.mu.Unlock()

	go p.worker(conn, workerID)
}

func (p *Producer) rotateConn(target core.Producer) error {
	p.mu.Lock()
	for p.dialing != nil {
		ch := p.dialing.done
		p.mu.Unlock()
		<-ch
		p.mu.Lock()
	}
	if p.conn != target {
		p.mu.Unlock()
		return nil
	}
	attempt := &dialAttempt{done: make(chan struct{})}
	p.dialing = attempt
	p.workerID++
	gen := p.workerID
	rawURL := p.url
	oldConn := p.conn
	p.conn = nil
	p.mu.Unlock()

	// Release the old native camera session before dialing a replacement.
	_ = oldConn.Stop()

	newConn, err := GetProducer(rawURL)

	p.mu.Lock()
	if p.dialing == attempt {
		p.dialing = nil
	}
	if err != nil {
		attempt.err = err
		if p.workerID == gen && p.state == stateStart {
			go p.reconnect(gen, 0)
		}
		close(attempt.done)
		p.mu.Unlock()
		return err
	}
	if p.workerID != gen {
		close(attempt.done)
		p.mu.Unlock()
		_ = newConn.Stop()
		return errors.New("streams: rotate cancelled")
	}

	for _, media := range newConn.GetMedias() {
		switch media.Direction {
		case core.DirectionRecvonly:
			for i, receiver := range p.receivers {
				codec := media.MatchCodec(receiver.Codec)
				if codec == nil {
					continue
				}
				track, err := newConn.GetTrack(media, codec)
				if err != nil {
					continue
				}
				receiver.Replace(track)
				p.receivers[i] = track
				break
			}
		case core.DirectionSendonly:
			for _, sender := range p.senders {
				codec := media.MatchCodec(sender.Codec)
				if codec == nil {
					continue
				}
				_ = newConn.(core.Consumer).AddTrack(media, codec, sender)
			}
		}
	}

	p.conn = newConn
	startWorker := p.state == stateStart
	close(attempt.done)
	p.mu.Unlock()

	if startWorker {
		go p.worker(newConn, gen)
	}
	return nil
}

func (p *Producer) stopIfUnused() {
	p.mu.Lock()
	defer p.mu.Unlock()

	for _, track := range p.receivers {
		if len(track.Node.Childs()) > 0 {
			return
		}
	}
	for _, track := range p.senders {
		if len(track.Node.Childs()) > 0 {
			return
		}
	}
	p.stopLocked()
}

func (p *Producer) stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stopLocked()
}

func (p *Producer) stopLocked() {
	switch p.state {
	case stateExternal:
		log.Trace().Msgf("[streams] skip stop external producer")
		return
	case stateNone:
		p.workerID++
		log.Trace().Msgf("[streams] skip stop none producer")
		return
	case stateStart, stateMedias, stateTracks:
		p.workerID++
	}

	log.Debug().Msgf("[streams] stop producer url=%s", p.url)

	if p.conn != nil {
		_ = p.conn.Stop()
		p.conn = nil
	}

	p.state = stateNone
	p.receivers = nil
	p.senders = nil
}
