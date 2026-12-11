# AGENTS.md

Rules for work in this fork. They also describe the intended separation
between upstream baresip code and comeback-phone-specific code.

## Upstream separation

- Keep `modules/ctrl_tcp/ctrl_tcp.c` as close to upstream as possible.
  Only add small, obvious hooks there.
- Put fork-specific control behaviour in dedicated files:
  - `comeback_phone/ctrl_tcp_auth.c`: password/authentication, X25519, AEAD, timers/backoff
  - `comeback_phone/ctrl_tcp_audio.c`: `netaudio` bridge and `get_audio_session`
  - `comeback_phone/ctrl_tcp_comeback_phone.c`: composition and other fork-specific commands
- Do not move upstream functionality into fork files merely to reduce the
  diff. The upstream file must remain recognizable for future syncs.
- Do not reformat, rename, or introduce constants into upstream code that
  this fork did not otherwise need to touch.
- Fork modules should depend on narrow opaque contexts and simple callbacks,
  not on each other's internals. In particular, auth must not know about
  `netaudio`, and the audio bridge must not know about passwords or AEAD keys
  beyond the session keys passed to it.

## Constants and strings

- Do not introduce magic numbers or duplicated protocol strings in fork code.
- Give every protocol size, port, timeout, buffer size, queue capacity, DSP
  coefficient, and command/response/config name a named constant in the
  file/module that owns it.
- Shared wire-format constants belong in `include/crypto_frame.h`.
- C varargs must be passed in the exact type expected by the callee; for
  example, `ODICT_INT` values are `int64_t`, regardless of the semantic type
  (such as a port) stored in the module.

## Real-time and memory rules

- No heap allocation after initialization in audio threads or callbacks.
- No blocking locks, disk I/O, logging to files, or other unbounded work in
  the real-time path.
- Real-time buffers must be fixed-size, contiguous allocations created before
  streaming starts. Do not let queues or scratch buffers grow during a call.
- Prefer stack snapshots and bounded lock-free/non-blocking handoffs. If a
  mutex is unavoidable, keep the critical section fixed and allocation-free.
- When a buffer must be handed between threads, bound the queue and drop or
  overwrite deterministically when full rather than blocking the audio path.
- Configure DSP stages before streaming where possible. Changing a DSP stage
  during a call is a configuration event, not part of normal audio processing.

## Endianness and wire format

- Encode every multi-byte wire field explicitly in big-endian network order.
- Pass the protocol field length (`CF_SEQ_LEN`, `CF_TS_LEN`, frame-length
  prefixes, …) to serialisation helpers; do not substitute a machine word
  size or another field's length.
- Store received socket-address lengths and use those lengths in `sendto`.
- Keep names and constants in sync with `src/protocol.rs` in the
  comeback-phone repository.

## Security

- Wipe secrets and derived keys on reset/teardown where the API allows it.
- Keep password and authentication-tag comparisons constant-time.
- Never log passwords, session keys, or authentication params.
- Authenticate a transport session before installing or trusting its audio
  keys.
- Validate ranges before narrowing integer types (for example, ports).
