## baresip fork for ComeBack-Phone

This is a fork of [baresip/baresip](https://github.com/baresip/baresip),
extended with two custom modules that let the
[ComeBack-Phone](https://github.com/evermind-zz/comeback-phone) Rust dialer
drive Baresip remotely over encrypted channels. Baresip remains the SIP user
agent; the dialer handles remote control, audio transport, recording, and DSP.

Upstream Baresip is otherwise unchanged. When pulling upstream changes, the
files to watch for conflicts are:

- `modules/ctrl_tcp/ctrl_tcp.c` (+ `tcp_netstring.*`, `netstring/`)
- `modules/netaudio/netaudio.c` (+ `netaudio.h`)
- `include/crypto_frame.h` (new, shared wire format)
- `modules/ctrl_tcp/CMakeLists.txt`, `modules/netaudio/CMakeLists.txt`

## Custom modules

### `ctrl_tcp` — password-gated TCP control channel

Listens on `ctrl_tcp_listen` (default `0.0.0.0:4444`) and speaks netstring-framed
JSON (`command`/`params`/`token` in, `response`/`ok`/`data` in, `event`/`type`
out). Only one control client at a time; a new connection replaces the old one.

Security (`ctrl_tcp_aead yes`, must match the dialer):

- Ephemeral X25519 handshake before `auth` — only public keys cross the wire in
  clear. The server authenticates its key with
  `HMAC-SHA256(HKDF(password), "kx-server" || client_pub || server_pub)`.
- All later traffic, including the password `auth` itself, is ChaCha20-Poly1305
  inside the netstring payload (same frame layout as audio, so the netstring
  parser is untouched). Keys are derived from the shared secret and never sent.
- Use a long, strong `ctrl_tcp_pass`: it keys the handshake authentication.

Extra commands beyond upstream: `auth`, `get_audio_session` (returns session id
+ audio ports), `get_call_state` (incl. `on_hold`), `accept`, `hold`, `resume`,
`sndcode`.

### `netaudio` — encrypted audio transport (sound-device replacement)

Replaces the local sound card (`audio_player`/`audio_source`). 20 ms PCMA
(G.711 A-law, 8 kHz mono, 160 B) frames, AEAD-encrypted with the shared
[frame layout](../include/crypto_frame.h):

```
[version:1][session_id:16][seq:8 BE][ts:8 BE][ciphertext][tag:16]
```

- **UDP** (default): datagrams on `netaudio_port` (default 5000, must stay
  outside the RTP port range). Peer address re-latches on every authenticated
  packet (NAT rebinding safe); 128-packet replay window; server `tx_seq`
  resets only on a new session.
- **TCP** (optional fallback): length-prefixed frames (`[len:2 BE]` + frame)
  on `netaudio_tcp_port` (0/unset = disabled). Single client; a new connection
  replaces the previous one. `TCP_NODELAY` and small buffers. When a TCP
  client is connected, both directions use it, otherwise UDP.
- The dialer selects the transport (`audio_transport = udp|tcp`) and falls
  back to UDP when the server advertises no TCP port.

## Building

Standard CMake build; needs libsodium. Only the modules ComeBack-Phone uses
are required:

```
cmake -B build -DMODULES="ctrl_tcp;netaudio;g711;stdio;menu;account;stun;ice;uuid"
cmake --build build
```

See [ComeBack-Phone's baresip-build.yml](https://github.com/evermind-zz/comeback-phone/blob/master/.github/workflows/baresip-build.yml)
for the full cross-compile matrix (x86_64, i686, aarch64, armv7hf, mips/mipsel ×
dynamic/static), which builds zlib, libsodium, mbedTLS and libre from source.

## Minimal config

```
module          ctrl_tcp.so
module          netaudio.so
ctrl_tcp_listen 0.0.0.0:4444
ctrl_tcp_pass   <strong-password>
ctrl_tcp_aead   yes
netaudio_listen 0.0.0.0   # use :: for a dual-stack IPv6 wildcard
netaudio_port   5000
netaudio_tcp_port 5000
audio_player    netaudio
audio_source    netaudio
```

Full examples live in the dialer repo (`docs/baresip.conf.example`,
`docs/baresip-fritzbox.conf.example`, `baresip-config/`).
