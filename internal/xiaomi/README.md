# Xiaomi Mi Home

[`new in v1.9.13`](https://github.com/AlexxIT/go2rtc/releases/tag/v1.9.13)

This source allows you to view cameras from the [Xiaomi Mi Home](https://home.mi.com/) ecosystem.

Since 2020, Xiaomi has introduced a unified protocol for cameras called `miss`. I think it means **Mi Secure Streaming**. Until this point, the camera protocols were in chaos. Almost every model had different authorization, encryption, command lists, and media packet formats.

go2rtc supports two formats: `xiaomi/mess` and `xiaomi/legacy`.
And multiple P2P protocols: `cs2+udp`, `cs2+tcp`, several versions of `tutk+udp`.

Almost all cameras in the `xiaomi/mess` format and the `cs2` protocol work well.
Older `xiaomi/legacy` format cameras may have support issues.
The `tutk` protocol is the worst thing that's ever happened to the P2P world. It works terribly.

**Important:**

1. **Not all cameras are supported**. The list of supported cameras is collected in [this issue](https://github.com/AlexxIT/go2rtc/issues/1982).
2. Each time you connect to the camera, you need Internet access to obtain encryption keys.
3. Connection to the camera is local only.

**Features:**

- Multiple Xiaomi accounts supported
- Cameras from multiple regions are supported for a single account
- Two-way audio is supported
- Cameras with multiple lenses are supported

## Setup

1. Go to go2rtc WebUI > Add > Xiaomi > Login with username and password
2. Receive verification code by email or phone if required.
3. Complete the captcha if required.
4. If everything is OK, your account will be added, and you can load cameras from it.

**Example**

```yaml
xiaomi:
  1234567890: V1:***

streams:
  xiaomi1: xiaomi://1234567890:cn@192.168.1.123?did=9876543210&model=isa.camera.hlc7
```

## Configuration

Quality in the `miss` protocol is specified by a number from 0 to 5. Usually 0 means auto, 1 - sd, 2 - hd.
Go2rtc by default sets quality to 2. But some new cameras have HD quality at number 3.
Old cameras may have broken codec settings at number 3, so this number should not be set for all cameras.

You can change camera quality: `subtype=hd/sd/auto/0-5`.

```yaml
streams:
  xiaomi1_hd: xiaomi://1234567890:i2@192.168.1.123?did=9876543210&model=chuangmi.camera.026c05&subtype=hd
  xiaomi1_sd: xiaomi://1234567890:i2@192.168.1.123?did=9876543210&model=chuangmi.camera.026c05&subtype=sd
```

On CS2 cameras, `subtype=hd` (main tier) and `subtype=sd` (native `640×360` tier, typically 20 fps HEVC) can run **simultaneously** against the same physical camera with no FFmpeg transcoding — ideal for multi-camera grid tiles alongside full-resolution playback. Note `producer.Stop()` closes CS2 sessions with `F0` teardown rather than sending `cmdVideoStop`, so stopping `_sd` never interrupts an active `_hd` stream.

You can use a second channel for dual cameras: `channel=2`.

```yaml
streams:
  xiaomi1: xiaomi://***&channel=2
```

## Cloud Relay & Relay-Media (cs2)

For cameras that sit behind strict symmetric NATs or firewalls where direct LAN or WAN hole-punching is not possible, this build supports Xiaomi's cloud relay and relay-media handoff protocol (`vendor=cs2`).

When a camera cannot be reached directly, go2rtc coordinates with Xiaomi's directory relays (`:32100`) and relay-media servers (`:25000`) using dynamic session reservation, `0x80`/`0x83` punch-hole handshakes, and device-authenticated `0xF9` routing. This delivers native full-resolution HEVC video and audio with sub-second latency without HLS transcoding.

See [`XIAOMI_CS2_RELAY.md`](../../XIAOMI_CS2_RELAY.md) for full technical and wire-protocol documentation.
