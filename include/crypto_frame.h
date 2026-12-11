/**
 * @file crypto_frame.h  Shared AEAD wire format for ctrl_tcp and netaudio
 *
 * Both channels use the same binary frame inside their respective transport
 * framing (netstring payload on TCP, whole datagram on UDP):
 *
 *   [version:1][session_id:16][seq:8 BE][ts:8 BE][ciphertext][tag:16]
 *
 * The header is the AEAD associated data. Keys are never sent over the wire;
 * they are derived from the configured password and the session id with
 * HKDF-SHA256 (one label per channel and direction). Keep the labels and
 * constants in sync with baresip-dialer/src/crypto.rs.
 */

#ifndef CRYPTO_FRAME_H
#define CRYPTO_FRAME_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <sodium.h>

#define CF_VERSION          1u
#define CF_VERSION_LEN      1u
#define CF_BITS_PER_BYTE    8u
#define CF_PORT_MAX         65535u
#define CF_X25519_CLAMP_LOW 248u
#define CF_X25519_CLAMP_HIGH 127u
#define CF_X25519_SET_BIT   64u
#define CF_SESSION_ID_LEN   16u
#define CF_SEQ_LEN          8u
#define CF_TS_LEN           8u
#define CF_TAG_LEN          16u
#define CF_KEY_LEN          32u
#define CF_NONCE_LEN        12u
#define CF_HEADER_LEN       (CF_VERSION_LEN + CF_SESSION_ID_LEN + CF_SEQ_LEN + CF_TS_LEN)
#define CF_AUDIO_RATE       8000u
#define CF_AUDIO_PTIME_MS   20u
#define CF_AUDIO_PAYLOAD    160u
#define CF_DEFAULT_PORT     5000u
#define CF_TCP_AUDIO_LEN_PREFIX 2u
#define CF_TCP_AUDIO_MAX_FRAME  2048u
#define CF_HEX_CHARS        3u   /* two hex digits + NUL */
#define CF_HEX_STEP         2u   /* bytes between hex digits */
#define CF_REPLAY_WINDOW    128u
#define CF_REPLAY_BYTES     (CF_REPLAY_WINDOW / CF_BITS_PER_BYTE)

#define CF_LABEL_CTRL_C2S   "ctrl_c2s"
#define CF_LABEL_CTRL_S2C   "ctrl_s2c"
#define CF_LABEL_AUDIO_C2S  "audio_c2s"
#define CF_LABEL_AUDIO_S2C  "audio_s2c"

/* X25519 bootstrap: password-derived key authenticates the server's
 * ephemeral public key. Kept in sync with baresip-dialer/src/crypto.rs. */
#define CF_X25519_KEY_LEN     32u
#define CF_KX_SALT            "baresip-kx-salt"
#define CF_KX_INFO            "kx_auth"
#define CF_KX_SERVER_CONTEXT  "kx-server"
#define CF_KX_PUB_LEN         CF_X25519_KEY_LEN
#define CF_KX_TAG_LEN         32u

/* Serialise `len` bytes of a big-endian value. The length always comes from
 * the protocol field being written (CF_SEQ_LEN, CF_TS_LEN, ...), never from a
 * generic word size. */
static inline void cf_store_be(uint8_t *p, size_t len, uint64_t v)
{
	for (size_t i = 0; i < len; i++)
		p[len - 1u - i] = (uint8_t)(v >> (CF_BITS_PER_BYTE * i));
}

static inline uint64_t cf_load_be(const uint8_t *p, size_t len)
{
	uint64_t v = 0;

	for (size_t i = 0; i < len; i++)
		v = (v << CF_BITS_PER_BYTE) | p[i];
	return v;
}

static inline void cf_nonce(uint64_t seq, uint8_t nonce[CF_NONCE_LEN])
{
	memset(nonce, 0, CF_NONCE_LEN);
	cf_store_be(nonce, CF_SEQ_LEN, seq);
}

/** Derive one 256-bit channel key from the PSK and session id. */
static inline int cf_derive_key(const uint8_t *psk, size_t psklen,
				const uint8_t sid[CF_SESSION_ID_LEN],
				const char *label, uint8_t out[CF_KEY_LEN])
{
	uint8_t prk[crypto_kdf_hkdf_sha256_KEYBYTES];

	if (!psk || !sid || !label || !out)
		return -1;

	if (crypto_kdf_hkdf_sha256_extract(prk, sid, CF_SESSION_ID_LEN,
					   psk, psklen) != 0)
		return -1;

	if (crypto_kdf_hkdf_sha256_expand(out, CF_KEY_LEN, label,
					  strlen(label), prk) != 0)
		return -1;

	return 0;
}

/** Encrypt a frame. Returns 0 on success, -1 if the output buffer is too small. */
static inline int cf_encrypt(const uint8_t key[CF_KEY_LEN],
			     const uint8_t sid[CF_SESSION_ID_LEN],
			     uint64_t seq, uint64_t ts,
			     const uint8_t *pt, size_t ptlen,
			     uint8_t *out, size_t out_size, size_t *outlen)
{
	uint8_t nonce[CF_NONCE_LEN];
	unsigned long long clen = 0;

	if (!key || !sid || !pt || !out || !outlen)
		return -1;
	if (out_size < CF_HEADER_LEN + ptlen + CF_TAG_LEN)
		return -1;

	out[0] = (uint8_t)CF_VERSION;
	memcpy(out + 1, sid, CF_SESSION_ID_LEN);
	cf_store_be(out + 1u + CF_SESSION_ID_LEN, CF_SEQ_LEN, seq);
	cf_store_be(out + 1u + CF_SESSION_ID_LEN + CF_SEQ_LEN, CF_TS_LEN, ts);
	cf_nonce(seq, nonce);

	if (crypto_aead_chacha20poly1305_ietf_encrypt(
		    out + CF_HEADER_LEN, &clen, pt, ptlen,
		    out, CF_HEADER_LEN, NULL, nonce, key) != 0)
		return -1;

	*outlen = CF_HEADER_LEN + (size_t)clen;
	return 0;
}

/** Decrypt a frame. The session id and version are checked before AEAD. */
static inline int cf_decrypt(const uint8_t key[CF_KEY_LEN],
			     const uint8_t sid[CF_SESSION_ID_LEN],
			     const uint8_t *data, size_t datalen,
			     uint64_t *seq_out, uint64_t *ts_out,
			     uint8_t *pt, size_t pt_size, size_t *ptlen_out)
{
	uint8_t nonce[CF_NONCE_LEN];
	unsigned long long ptlen = 0;
	uint64_t seq;

	if (!key || !sid || !data || !pt || !ptlen_out)
		return -1;
	if (datalen < CF_HEADER_LEN + CF_TAG_LEN)
		return -1;
	if (data[0] != CF_VERSION)
		return -1;
	if (memcmp(data + 1, sid, CF_SESSION_ID_LEN) != 0)
		return -1;

	seq = cf_load_be(data + 1u + CF_SESSION_ID_LEN, CF_SEQ_LEN);
	if (ts_out)
		*ts_out = cf_load_be(data + 1u + CF_SESSION_ID_LEN + CF_SEQ_LEN,
				     CF_TS_LEN);
	if (pt_size < datalen - CF_HEADER_LEN - CF_TAG_LEN)
		return -1;

	cf_nonce(seq, nonce);
	if (crypto_aead_chacha20poly1305_ietf_decrypt(
		    pt, &ptlen, NULL,
		    data + CF_HEADER_LEN, datalen - CF_HEADER_LEN,
		    data, CF_HEADER_LEN, nonce, key) != 0)
		return -1;

	if (seq_out)
		*seq_out = seq;
	*ptlen_out = (size_t)ptlen;
	return 0;
}

/** Derive the X25519 bootstrap authentication key from the password. */
static inline int cf_derive_kx_auth_key(const uint8_t *pw, size_t pwlen,
					uint8_t out[CF_KEY_LEN])
{
	uint8_t prk[crypto_kdf_hkdf_sha256_KEYBYTES];

	if (!pw || !out)
		return -1;
	if (crypto_kdf_hkdf_sha256_extract(prk,
					   (const uint8_t *)CF_KX_SALT,
					   strlen(CF_KX_SALT), pw, pwlen) != 0)
		return -1;
	if (crypto_kdf_hkdf_sha256_expand(out, CF_KEY_LEN, CF_KX_INFO,
					  strlen(CF_KX_INFO), prk) != 0)
		return -1;
	return 0;
}

/** HMAC proving the server knows the password (authenticates kx_pub). */
static inline void cf_kx_server_tag(const uint8_t key[CF_KEY_LEN],
				    const uint8_t client_pub[CF_KX_PUB_LEN],
				    const uint8_t server_pub[CF_KX_PUB_LEN],
				    uint8_t tag[CF_KX_TAG_LEN])
{
	crypto_auth_hmacsha256_state st;

	crypto_auth_hmacsha256_init(&st, key, CF_KEY_LEN);
	crypto_auth_hmacsha256_update(&st,
		(const unsigned char *)CF_KX_SERVER_CONTEXT,
		strlen(CF_KX_SERVER_CONTEXT));
	crypto_auth_hmacsha256_update(&st, client_pub, CF_KX_PUB_LEN);
	crypto_auth_hmacsha256_update(&st, server_pub, CF_KX_PUB_LEN);
	crypto_auth_hmacsha256_final(&st, tag);
}

/** 128-packet sliding replay window (matches ReplayWindow in crypto.rs). */
struct cf_replay {
	uint64_t highest;
	bool have;
	uint8_t bitmap[CF_REPLAY_BYTES];
};

static inline void cf_replay_reset(struct cf_replay *r)
{
	if (!r)
		return;
	r->highest = 0;
	r->have = false;
	memset(r->bitmap, 0, sizeof(r->bitmap));
}

static inline bool cf_replay_accept(struct cf_replay *r, uint64_t seq)
{
	uint64_t h;
	uint64_t diff;

	if (!r)
		return false;
	if (!r->have) {
		r->have = true;
		r->highest = seq;
		r->bitmap[0] |= 1u;
		return true;
	}
	h = r->highest;
	if (seq > h) {
		diff = seq - h;
		if (diff >= CF_REPLAY_WINDOW) {
			memset(r->bitmap, 0, sizeof(r->bitmap));
		}
		else {
			/* Shift the whole bitmap left by `diff` bits. */
			for (uint64_t k = 0; k < diff; k++) {
				for (size_t b = sizeof(r->bitmap); b > 0; b--) {
					uint8_t carry = (b > 1) ? (uint8_t)(r->bitmap[b - 2u] >> 7) : 0u;
					r->bitmap[b - 1u] = (uint8_t)((r->bitmap[b - 1u] << 1) | carry);
				}
			}
		}
		r->bitmap[0] |= 1u;
		r->highest = seq;
		return true;
	}
	diff = h - seq;
	if (diff >= CF_REPLAY_WINDOW)
		return false;
	if (r->bitmap[diff / CF_BITS_PER_BYTE] &
	    (1u << (diff % CF_BITS_PER_BYTE)))
		return false;
	r->bitmap[diff / CF_BITS_PER_BYTE] |=
		(uint8_t)(1u << (diff % CF_BITS_PER_BYTE));
	return true;
}

#endif /* CRYPTO_FRAME_H */
