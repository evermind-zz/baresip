/**
 * @file ctrl_tcp_wire.h  Shared JSON names and encoding helpers for ctrl_tcp
 *
 * Fork-specific modules that build ctrl_tcp messages use these helpers so the
 * wire names and the netstring framing stay in one place.
 */

#ifndef CTRL_TCP_WIRE_H
#define CTRL_TCP_WIRE_H

#include <stddef.h>
#include <stdint.h>

#include <re.h>

/* Command names. Keep in sync with src/protocol.rs. */
#define CTRL_CMD_AUTH                 "auth"
#define CTRL_CMD_KX_HELLO             "kx_hello"
#define CTRL_CMD_GET_AUDIO_SESSION    "get_audio_session"
#define CTRL_CMD_GET_CALL_STATE       "get_call_state"

/* Response/event field names. Keep in sync with src/protocol.rs. */
#define CTRL_KEY_RESPONSE      "response"
#define CTRL_KEY_OK            "ok"
#define CTRL_KEY_DATA          "data"
#define CTRL_KEY_TOKEN         "token"
#define CTRL_KEY_SESSION_ID    "session_id"
#define CTRL_KEY_KX_PUB        "kx_pub"
#define CTRL_KEY_KX_TAG        "kx_tag"
#define CTRL_KEY_SESSION_KEY_TX "session_key_tx"
#define CTRL_KEY_SESSION_KEY_RX "session_key_rx"
#define CTRL_KEY_UDP_PORT      "udp_port"
#define CTRL_KEY_TCP_PORT      "tcp_port"
#define CTRL_KEY_HAS_CALL      "has_call"
#define CTRL_KEY_CALL_STATE    "call_state"
#define CTRL_KEY_CALL_INCOMING "call_incoming"
#define CTRL_KEY_ON_HOLD       "on_hold"
#define CTRL_KEY_PEERURI       "peeruri"
#define CTRL_KEY_CALL_ID       "call_id"

/* Hex formatting: two hex digits per byte plus a NUL. */
#define CTRL_HEX_STEP  2u
#define CTRL_HEX_CHARS 3u
#define CTRL_HEX_BUF_LEN(bytes) ((bytes) * CTRL_HEX_STEP + 1u)

/** Reset @p mb to the netstring header and JSON-encode @p od into it. */
int ctrl_tcp_wire_encode_json(struct mbuf *mb, struct odict *od);

/** Write @p len bytes as lowercase hex plus NUL. */
void ctrl_tcp_wire_hex(char *out, const uint8_t *in, size_t len);

#endif /* CTRL_TCP_WIRE_H */
