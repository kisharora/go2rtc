package miss

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/AlexxIT/go2rtc/pkg/tutk"
	"github.com/AlexxIT/go2rtc/pkg/xiaomi/crypto"
	"github.com/AlexxIT/go2rtc/pkg/xiaomi/miss/cs2"
)

const (
	codecH264 = 4
	codecH265 = 5
	codecPCM  = 1024
	codecPCMU = 1026
	codecPCMA = 1027
	codecOPUS = 1032
)

type Conn interface {
	Protocol() string
	Version() string
	ReadCommand() (cmd uint32, data []byte, err error)
	WriteCommand(cmd uint32, data []byte) error
	ReadPacket() (hdr, payload []byte, err error)
	WritePacket(hdr, payload []byte) error
	RemoteAddr() net.Addr
	SetDeadline(t time.Time) error
	Close() error
}

func NewClient(rawURL string) (*Client, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}

	// 1. Check if we can create shared key.
	query := u.Query()
	key, err := crypto.CalcSharedKey(query.Get("device_public"), query.Get("client_private"))
	if err != nil {
		return nil, err
	}

	model := query.Get("model")

	// All aliases of one camera share native ownership. An unmeasured second
	// SD/HD peer is unsafe on older models such as ipc019. go2rtc still shares
	// each existing producer with any number of downstream consumers, and an
	// ffmpeg derivative of that producer never creates another MISS client.
	release, err := cameraSessions.acquire(physicalCameraKey(u))
	if err != nil {
		return nil, err
	}
	owned := false
	defer func() {
		if !owned {
			release()
		}
	}()

	// 2. Check if this vendor supported.
	dialStart := time.Now()
	var conn Conn
	var local LocalAttempt
	authenticated := false
	var localLoginMs int64
	switch s := query.Get("vendor"); s {
	case "cs2":
		options, optionErr := cs2TransportOptions(query)
		if optionErr != nil {
			return nil, optionErr
		}
		// Cloud-assisted discovery may choose a public direct peer or relay.
		// A configured LAN attempt is sequential, bounded and opt-in.
		if p2pID := query.Get("p2p_id"); p2pID != "" {
			lan, budget, profileErr := localFirstProfile(query)
			if profileErr != nil {
				return nil, profileErr
			}
			if budget > 0 && !options.RelayOnly {
				conn, local, err = attemptLocal(lan, budget,
					func(host string, deadline time.Time) (Conn, error) {
						c, e := cs2.DialUntil(host, "udp", options, deadline)
						if e != nil {
							return nil, e
						}
						return c, nil
					},
					func(c Conn, deadline time.Time) error {
						start := time.Now()
						e := loginUntil(c, query.Get("client_public"), query.Get("sign"), deadline)
						localLoginMs = time.Since(start).Milliseconds()
						return e
					})
				// Log before fallback so a later cloud failure cannot hide the
				// bounded local outcome. No host, device ID or auth data is logged.
				fmt.Printf("[miss] local-first outcome=%s elapsed_ms=%d\n", local.Outcome, local.ElapsedMs)
				if err == nil {
					authenticated = true
					break
				}
				var closeFailure localCloseError
				if errors.As(err, &closeFailure) {
					return nil, err
				}
			}
			// One connection attempt, relays in turn (never in parallel).
			hosts := []string{u.Host}
			if alt := query.Get("relay_alt"); alt != "" {
				hosts = append(hosts, strings.Split(alt, ",")...)
			}
			for _, host := range hosts {
				if conn, err = cs2.DialCloudWithOptions(p2pID, host, options); err == nil {
					break
				}
			}
		} else {
			conn, err = cs2.DialWithOptions(u.Host, query.Get("transport"), options)
		}
	case "tutk":
		conn, err = tutk.Dial(u.Host, query.Get("uid"), "Miss", "client")
	default:
		err = fmt.Errorf("miss: unsupported vendor %s", s)
	}

	if err != nil {
		return nil, err
	}

	dialMs := time.Since(dialStart).Milliseconds()
	loginMs := localLoginMs
	if authenticated {
		dialMs -= localLoginMs
	} else {
		err = login(conn, query.Get("client_public"), query.Get("sign"))
		loginMs = time.Since(dialStart).Milliseconds() - dialMs
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	owned = true
	return &Client{Conn: conn, key: key, model: model, releaseNative: release,
		DialMs: dialMs, LoginMs: loginMs, Local: local}, nil
}

// Explicit per-camera profiles allow controlled physical A/B tests without
// changing other camera sessions or treating one model's result as universal.
func cs2TransportOptions(query url.Values) (cs2.TransportOptions, error) {
	var options cs2.TransportOptions
	if value := query.Get("cs2_cloud_source_ip"); value != "" {
		ip := net.ParseIP(value)
		if ip == nil || ip.To4() == nil || (!ip.IsGlobalUnicast() && !ip.IsLoopback()) {
			return options, errors.New("miss: cs2_cloud_source_ip must be a local unicast IPv4 address")
		}
		options.CloudSourceIP = ip.To4()
	}
	switch query.Get("cs2_route") {
	case "", "auto":
	case "relay":
		options.RelayOnly = true
	default:
		return options, errors.New("miss: cs2_route must be auto or relay")
	}
	if value := query.Get("ack_ms"); value != "" {
		ms, err := strconv.Atoi(value)
		if err != nil || ms != 5 && ms != 10 && ms != 20 {
			return options, errors.New("miss: ack_ms must be 5, 10 or 20")
		}
		options.ACKInterval = time.Duration(ms) * time.Millisecond
		options.ACKIntervalExplicit = true
	}
	if value := query.Get("gap_ms"); value != "" {
		ms, err := strconv.Atoi(value)
		if err != nil || ms < 100 || ms > 15000 {
			return options, errors.New("miss: gap_ms must be between 100 and 15000")
		}
		options.GapTimeout = time.Duration(ms) * time.Millisecond
	}
	return options, nil
}

type Client struct {
	historyMu          sync.Mutex
	history            *HistoryTransfer
	historyClips       []HistoryClip
	historyCatalogueAt time.Time
	historyEventItems  []HistoryEvent
	historyEventsAt    time.Time
	Conn
	key   []byte
	model string
	// Connect timing for the session log: transport (cs2/tutk) and login.
	DialMs, LoginMs int64
	Local           LocalAttempt
	releaseNative   func()
	closeOnce       sync.Once
	closeErr        error
}

func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		c.closeErr = c.Conn.Close()
		if c.releaseNative != nil {
			c.releaseNative()
		}
	})
	return c.closeErr
}

const (
	cmdAuthReq           = 0x100
	cmdAuthRes           = 0x101
	cmdVideoStart        = 0x102
	cmdVideoStop         = 0x103
	cmdAudioStart        = 0x104
	cmdAudioStop         = 0x105
	cmdSpeakerStartReq   = 0x106
	cmdSpeakerStartRes   = 0x107
	cmdSpeakerStop       = 0x108
	cmdStreamCtrlReq     = 0x109
	cmdStreamCtrlRes     = 0x10A
	cmdGetAudioFormatReq = 0x10B
	cmdGetAudioFormatRes = 0x10C
	cmdPlaybackReq       = 0x10D
	cmdPlaybackRes       = 0x10E
	cmdDevInfoReq        = 0x110
	cmdDevInfoRes        = 0x111
	cmdMotorReq          = 0x112
	cmdMotorRes          = 0x113
	cmdEncoded           = 0x1001
)

func login(conn Conn, clientPublic, sign string) error {
	return loginUntil(conn, clientPublic, sign, time.Now().Add(8*time.Second))
}
func loginUntil(conn Conn, clientPublic, sign string, deadline time.Time) error {
	// cloudHandshake clears its socket deadline. Without an auth deadline,
	// ReadCommand can wait forever while the stream's reconnect mutex is held,
	// preventing every subsequent viewer from opening that camera.
	if err := conn.SetDeadline(deadline); err != nil {
		return fmt.Errorf("miss: auth deadline: %w", err)
	}
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	s := fmt.Sprintf(`{"public_key":"%s","sign":"%s","uuid":"","support_encrypt":0}`, clientPublic, sign)
	if err := conn.WriteCommand(cmdAuthReq, []byte(s)); err != nil {
		return err
	}

	_, data, err := conn.ReadCommand()
	if err != nil {
		return err
	}

	if !bytes.Contains(data, []byte(`"result":"success"`)) {
		return fmt.Errorf("miss: auth: %s", data)
	}

	return nil
}

func (c *Client) Version() string {
	return fmt.Sprintf("%s (%s)", c.Conn.Version(), c.model)
}

func (c *Client) WriteCommand(data []byte) error {
	data, err := crypto.Encode(data, c.key)
	if err != nil {
		return err
	}
	return c.Conn.WriteCommand(cmdEncoded, data)
}

const (
	ModelDafang  = "isa.camera.df3"
	ModelLoockV2 = "loock.cateye.v02"
	ModelC200    = "chuangmi.camera.046c04"
	ModelC300    = "chuangmi.camera.72ac1"
	// ModelDinglingN1 ignores videoquality 2 entirely — it only starts the
	// media engine at quality 3 (2304x1296 HEVC). Same behaviour as C200/C300.
	ModelDinglingN1 = "xiaovv.camera.fjcam6"
	// ModelXiaofang looks like it has the same firmware as the ModelDafang.
	// There is also an older model "isa.camera.isc5" that only works with the legacy protocol.
	ModelXiaofang = "isa.camera.isc5c1"
)

func (c *Client) StartMedia(channel, quality, audio string) error {
	switch c.model {
	case ModelDafang, ModelXiaofang:
		var q, a byte
		if quality == "sd" {
			q = 1 // 0 - hd, 1 - sd, default - hd
		}
		if audio != "0" {
			a = 1 // 0 - off, 1 - on, default - on
		}

		return errors.Join(
			c.WriteCommand(dafangVideoQuality(q)),
			c.WriteCommand(dafangVideoStart(1, a)),
		)
	}

	// 0 - auto, 1 - sd, 2 - hd, default - hd
	switch quality {
	case "", "hd":
		// Some models have broken codec settings in quality 3.
		// Some models have low quality in quality 2.
		// Different models require different default quality settings.
		switch c.model {
		case ModelC200, ModelC300, ModelDinglingN1:
			quality = "3"
		default:
			quality = "2"
		}
	case "sd":
		quality = "1"
	case "auto":
		quality = "0"
	}

	if audio == "" {
		audio = "1"
	}

	data := binary.BigEndian.AppendUint32(nil, cmdVideoStart)
	switch channel {
	case "", "0":
		data = fmt.Appendf(data, `{"videoquality":%s,"enableaudio":%s}`, quality, audio)
	default:
		data = fmt.Appendf(data, `{"videoquality":-1,"videoquality2":%s,"enableaudio":%s}`, quality, audio)
	}
	if err := c.WriteCommand(data); err != nil {
		return err
	}
	return nil
}

// Motor sends one pan/tilt step, as Xiaomi Home does over the P2P session.
func (c *Client) Motor(dir string) error {
	op := map[string]int{"left": 1, "right": 2, "up": 3, "down": 4}[dir]
	if op == 0 {
		return fmt.Errorf("miss: motor: unknown direction %q", dir)
	}
	data := binary.BigEndian.AppendUint32(nil, cmdMotorReq)
	data = fmt.Appendf(data, `{"op":%d}`, op)
	return c.WriteCommand(data)
}

func (c *Client) StopMedia() error {
	data := binary.BigEndian.AppendUint32(nil, cmdVideoStop)
	return c.WriteCommand(data)
}

func (c *Client) StartAudio() error {
	data := binary.BigEndian.AppendUint32(nil, cmdAudioStart)
	return c.WriteCommand(data)
}

func (c *Client) StartSpeaker() error {
	data := binary.BigEndian.AppendUint32(nil, cmdSpeakerStartReq)
	return c.WriteCommand(data)
}

// SpeakerCodec if the camera model has a non-standard two-way codec.
func (c *Client) SpeakerCodec() uint32 {
	switch c.model {
	case ModelDafang, ModelXiaofang, "isa.camera.hlc6":
		return codecPCM
	case "chuangmi.camera.72ac1":
		return codecOPUS
	}
	return 0
}

const hdrSize = 32

func (c *Client) ReadPacket() (*Packet, error) {
	hdr, payload, err := c.Conn.ReadPacket()
	if err != nil {
		return nil, fmt.Errorf("miss: read media: %w", err)
	}

	if len(hdr) < hdrSize {
		return nil, fmt.Errorf("miss: packet header too small")
	}

	payload, err = crypto.Decode(payload, c.key)
	if err != nil {
		return nil, err
	}

	pkt := &Packet{
		CodecID:  binary.LittleEndian.Uint32(hdr[4:]),
		Sequence: binary.LittleEndian.Uint32(hdr[8:]),
		Flags:    binary.LittleEndian.Uint32(hdr[12:]),
		Payload:  payload,
	}

	switch c.model {
	case ModelDafang, ModelXiaofang, ModelLoockV2:
		// Dafang has ts in sec
		// LoockV2 has ts in msec for video, but zero ts for audio
		pkt.Timestamp = uint64(time.Now().UnixMilli())
	default:
		pkt.Timestamp = binary.LittleEndian.Uint64(hdr[16:])
	}

	return pkt, nil
}

func (c *Client) WriteAudio(codecID uint32, payload []byte) error {
	payload, err := crypto.Encode(payload, c.key) // new payload will have new size!
	if err != nil {
		return err
	}

	n := uint32(len(payload))

	header := make([]byte, hdrSize)
	binary.LittleEndian.PutUint32(header, n)
	binary.LittleEndian.PutUint32(header[4:], codecID)
	binary.LittleEndian.PutUint64(header[16:], uint64(time.Now().UnixMilli())) // not really necessary
	return c.Conn.WritePacket(header, payload)
}

type Packet struct {
	//Length    uint32
	CodecID   uint32
	Sequence  uint32
	Flags     uint32
	Timestamp uint64 // msec
	//TimestampS uint32
	//Reserved uint32
	Payload []byte
}

func (p *Packet) SampleRate() uint32 {
	// flag:         1 0011 000 - sample rate 16000
	// flag: 100 00 01 0000 000 - sample rate  8000
	v := (p.Flags >> 3) & 0b1111
	if v != 0 {
		return 16000
	}
	return 8000
}

//func (p *Packet) AudioUnknown1() byte {
//	return byte((p.Flags >> 7) & 0b11)
//}
//
//func (p *Packet) AudioUnknown2() byte {
//	return byte((p.Flags >> 9) & 0b11)
//}

func dafangRaw(cmd uint32, args ...byte) []byte {
	payload := tutk.ICAM(cmd, args...)

	data := make([]byte, 4+len(payload)*2)
	copy(data, "\x7f\xff\xff\xff")
	hex.Encode(data[4:], payload)
	return data
}

// DafangVideoQuality 0 - hd, 1 - sd
func dafangVideoQuality(quality uint8) []byte {
	return dafangRaw(0xff07d5, quality)
}

func dafangVideoStart(video, audio uint8) []byte {
	return dafangRaw(0xff07d8, video, audio)
}

//func dafangLeft() []byte {
//	return dafangRaw(0xff2404, 2, 0, 5)
//}
//
//func dafangRight() []byte {
//	return dafangRaw(0xff2404, 1, 0, 5)
//}
//
//func dafangUp() []byte {
//	return dafangRaw(0xff2404, 0, 2, 5)
//}
//
//func dafangDown() []byte {
//	return dafangRaw(0xff2404, 0, 1, 5)
//}
//
//func dafangStop() []byte {
//	return dafangRaw(0xff2404, 0, 0, 5)
//}
