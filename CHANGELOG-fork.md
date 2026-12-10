# Baresip fork changelog

Fork-specific changes on top of upstream baresip. Upstream history stays in
[CHANGELOG.md](CHANGELOG.md).

## Unreleased (for the upcoming comeback-phone 0.4.0)

### Changed
- `ctrl_tcp`: the encrypted control layer moved to `ctrl_tcp_auth.c`.
  `ctrl_tcp.c` keeps only hooks (decrypt, command dispatch, send, connection
  lifecycle); the auth state, X25519 bootstrap, AEAD keys, `get_audio_session`
  and `get_call_state` and their constants live in the new file.
- `netaudio`: session keys, peer address, replay window and the transmit
  sequence are guarded by a mutex, and a TCP client is only promoted to active
  after its first frame authenticates.
- `crypto_frame`: the big-endian helpers serialise with the protocol field
  length (`CF_SEQ_LEN`, `CF_TS_LEN`) instead of a word size.
- Build: `netaudio` is registered on Linux only (it uses POSIX sockets and
  `MSG_NOSIGNAL`).

### Fixed
- `ctrl_tcp`: connections that do not authenticate within 10 s are dropped.
- `ctrl_tcp`: passwords that do not fit the 256-byte buffer are rejected
  instead of silently truncated, derived keys are wiped on connection teardown,
  and the netaudio symbol is resolved once instead of leaking a `dlopen`
  reference per re-authentication.

## Released with b1681dd4 (compatible with comeback-phone v0.3.0)

### Added
- `ctrl_tcp`: ChaCha20-Poly1305 encryption of the control channel with an
  X25519 bootstrap authenticated by a password-derived HMAC. The password is
  only sent inside the encrypted channel. Channel keys are derived with
  HKDF-SHA256 from the shared secret and a fresh session id.
- `ctrl_tcp`: `get_call_state` command reporting the active call (state, peer,
  id, incoming, on-hold), so a reconnecting dialer can resynchronise.
- `netaudio`: encrypted UDP audio transport plus an optional length-prefixed
  TCP transport on the same port, with single-client replace semantics.
- `include/crypto_frame.h`: shared wire format, key derivation, nonce and
  replay-window helpers used by both modules.

### Changed
- `ctrl_tcp`: audio session keys are installed only after a client
  authenticates.
- `netaudio`: the TCP client is refcounted, so a file descriptor cannot be
  closed or reused while an audio thread still uses it; the accept flag and
  peer state are atomics.
- `netaudio`: playback paces on absolute monotonic deadlines, and TCP sends
  are non-blocking (a full socket buffer drops one frame instead of stalling
  the audio thread).
- Build: modules find libsodium and its headers in the target sysroot, a
  `FindMBEDTLS` module is provided for libre consumers, and the C
  dependencies are built with `CMAKE_BUILD_TYPE=Release`.

### Fixed
- `ctrl_tcp`: netstring parser out-of-bounds read and unbounded receive
  buffering (receive frames are now capped at 1 MiB).
- `ctrl_tcp`: the auth password was written to the debug log.
- `ctrl_tcp`: constant-time password comparison, authentication backoff
  across connections, and AEAD no longer starts with an empty password.
- `netaudio`: legacy session keys come from libsodium instead of an unchecked
  `/dev/urandom` read; `dlopen` uses `RTLD_LOCAL`; session keys are wiped when
  the module is closed.
