/**
 * @file ctrl_tcp_auth.c  Encrypted control channel for ctrl_tcp
 *
 * X25519 bootstrap, password authentication, AEAD framing and the commands
 * that belong to the encrypted layer. ctrl_tcp.c only calls into this file.
 */

#include <string.h>
#include <stdio.h>
#include <stdint.h>

#include <re.h>
#include <baresip.h>

#include "crypto_frame.h"
#include "tcp_netstring.h"
#include "ctrl_tcp_auth.h"

#ifndef STATIC
#include <dlfcn.h>
#endif

/* ---- protocol constants (only used by this file) ---- */

#define CTRL_CMD_AUTH "auth"
#define CTRL_CMD_KX_HELLO "kx_hello"

#define CTRL_KEY_RESPONSE "response"
#define CTRL_KEY_OK "ok"
#define CTRL_KEY_DATA "data"
#define CTRL_KEY_TOKEN "token"
#define CTRL_KEY_SESSION_ID "session_id"
#define CTRL_KEY_KX_PUB "kx_pub"
#define CTRL_KEY_KX_TAG "kx_tag"

#define CTRL_AUTH_TIMEOUT_MS 10000
#define CTRL_AUTH_FAIL_CLOSE_MS 1
#define CTRL_HEX_BUF_LEN(bytes) ((bytes) * CF_HEX_STEP + 1u)
#define CTRL_PASSWORD_MAX 256
#define CTRL_AUTH_MAX_FAILURES 5
#define CTRL_AUTH_BACKOFF_BASE_MS 500
#define CTRL_AUTH_BACKOFF_MAX_SHIFT 4
#define CTRL_ODICT_SIZE 8
#define CTRL_MODULE_PATH_MAX 256
#define CTRL_ERROR_STR_MAX 256

struct ctrl_tcp_auth {
	bool aead;
	bool kx_ready;
	bool authenticated;
	int failed_attempts;
	char password[CTRL_PASSWORD_MAX];

	struct ctrl_tcp_auth_session session;
	uint8_t ctrl_tx[CF_KEY_LEN];   /* server -> client */
	uint8_t ctrl_rx[CF_KEY_LEN];   /* client -> server */
	uint64_t ctrl_rx_seq;
	uint64_t ctrl_tx_seq;

	struct tmr close_tmr;
	struct ctrl_tcp_auth_hooks hooks;
	void *arg;
};

/* Failed-auth throttle, shared across connections: a new TCP connection
 * replaces the old one, so a per-connection counter alone is no limit. */
static struct {
	unsigned failures;
	uint64_t block_until;
} auth_guard;

/* ---- helpers ---- */

static int auth_print_handler(const char *p, size_t size, void *arg)
{
	struct mbuf *mb = arg;

	return mbuf_write_mem(mb, (uint8_t *)p, size);
}

static int encode_to_mbuf(struct mbuf *mb, struct odict *od)
{
	struct re_printf pf = {auth_print_handler, mb};

	mbuf_reset(mb);
	mb->pos = NETSTRING_HEADER_SIZE;
	return json_encode_odict(&pf, od);
}

static int encode_response(struct mbuf *resp, int err, const char *token,
			   const char *session_id, const char *kx_pub,
			   const char *kx_tag)
{
	struct odict *od = NULL;
	char m[CTRL_ERROR_STR_MAX];
	int e;

	e = odict_alloc(&od, CTRL_ODICT_SIZE);
	if (e)
		return e;

	e |= odict_entry_add(od, CTRL_KEY_RESPONSE, ODICT_BOOL, true);
	e |= odict_entry_add(od, CTRL_KEY_OK, ODICT_BOOL, (bool)!err);
	e |= odict_entry_add(od, CTRL_KEY_DATA, ODICT_STRING,
			     err ? str_error(err, m, sizeof(m)) : "");
	if (token)
		e |= odict_entry_add(od, CTRL_KEY_TOKEN, ODICT_STRING, token);
	if (session_id)
		e |= odict_entry_add(od, CTRL_KEY_SESSION_ID, ODICT_STRING,
				     session_id);
	if (kx_pub)
		e |= odict_entry_add(od, CTRL_KEY_KX_PUB, ODICT_STRING, kx_pub);
	if (kx_tag)
		e |= odict_entry_add(od, CTRL_KEY_KX_TAG, ODICT_STRING, kx_tag);

	if (!e)
		e = encode_to_mbuf(resp, od);

	mem_deref(od);
	return e;
}

static void auth_hex(char *out, const uint8_t *in, size_t len)
{
	for (size_t i = 0; i < len; i++)
		snprintf(out + i * CF_HEX_STEP, CF_HEX_CHARS, "%02x", in[i]);
}

static bool password_matches(const char *given, const char *expected)
{
	size_t glen = given ? strlen(given) : 0;
	size_t elen = strlen(expected);

	if (glen != elen)
		return false;
	return sodium_memcmp(given, expected, elen) == 0;
}

/* ---- frame encryption ---- */

static int auth_send_frame(struct ctrl_tcp_auth *auth, struct tcp_conn *tc,
		       struct mbuf *mb)
{
	const uint8_t *plain;
	size_t plainlen, flen, outlen;
	uint8_t *fbuf = NULL;
	struct mbuf *out = NULL;
	int err;

	if (!tc)
		return EINVAL;
	if (!auth->aead || !auth->kx_ready)
		return tcp_send(tc, mb);

	plain = mbuf_buf(mb);
	plainlen = mbuf_get_left(mb);
	flen = plainlen + CF_HEADER_LEN + CF_TAG_LEN;
	fbuf = mem_alloc(flen, NULL);
	if (!fbuf)
		return ENOMEM;

	err = cf_encrypt(auth->ctrl_tx, auth->session.session_id,
			 ++auth->ctrl_tx_seq, 0, plain, plainlen, fbuf, flen,
			 &outlen);
	if (err)
		goto out;

	out = mbuf_alloc(NETSTRING_HEADER_SIZE + outlen);
	if (!out) {
		err = ENOMEM;
		goto out;
	}
	out->pos = NETSTRING_HEADER_SIZE;
	err = mbuf_write_mem(out, fbuf, outlen);
	if (!err) {
		out->pos = NETSTRING_HEADER_SIZE;
		err = tcp_send(tc, out);
	}

 out:
	mem_deref(out);
	mem_deref(fbuf);
	return err;
}

static int auth_decrypt_into(struct ctrl_tcp_auth *auth,
			     const uint8_t *payload, size_t len,
			     struct mbuf *out)
{
	uint8_t *pt;
	size_t ptlen = 0;
	uint64_t seq = 0, ts = 0;
	int err;

	pt = mem_alloc(len, NULL);
	if (!pt)
		return ENOMEM;

	err = cf_decrypt(auth->ctrl_rx, auth->session.session_id, payload, len,
			 &seq, &ts, pt, len, &ptlen);
	if (err || seq <= auth->ctrl_rx_seq) {
		mem_deref(pt);
		return EPROTO;
	}
	auth->ctrl_rx_seq = seq;

	out->pos = 0;
	out->end = 0;
	err = mbuf_write_mem(out, pt, ptlen);
	if (!err)
		err = mbuf_write_u8(out, 0);
	out->pos = 0;
	mem_deref(pt);
	return err;
}

int ctrl_tcp_auth_prepare(struct ctrl_tcp_auth *auth,
			  const struct mbuf *in, struct mbuf **out)
{
	struct mbuf *dec;
	int err;

	if (!out)
		return EINVAL;
	*out = NULL;
	if (!auth || !auth->aead || !auth->kx_ready)
		return 0;

	dec = mbuf_alloc(mbuf_get_left(in));
	if (!dec)
		return ENOMEM;
	err = auth_decrypt_into(auth, mbuf_buf(in), mbuf_get_left(in), dec);
	if (err) {
		mem_deref(dec);
		return err;
	}
	*out = dec;
	return 0;
}

int ctrl_tcp_auth_send_authenticated(struct ctrl_tcp_auth *auth,
				     struct tcp_conn *tc, struct mbuf *mb)
{
	if (!auth || !tc || !auth->authenticated)
		return 0;
	return auth_send_frame(auth, tc, mb);
}

/* ---- X25519 bootstrap and authentication ---- */

static int kx_hello(struct ctrl_tcp_auth *auth, struct tcp_conn *tc,
		    const char *prm, struct mbuf *resp, const char *tok)
{
	uint8_t client_pub[CF_KX_PUB_LEN];
	uint8_t server_sk[CF_KEY_LEN], server_pk[CF_KX_PUB_LEN];
	uint8_t shared[CF_KEY_LEN];
	uint8_t sid[CF_SESSION_ID_LEN];
	uint8_t auth_key[CF_KEY_LEN];
	uint8_t tag[CF_KX_TAG_LEN];
	char server_pub_hex[CTRL_HEX_BUF_LEN(CF_KX_PUB_LEN)] = "";
	char tag_hex[CTRL_HEX_BUF_LEN(CF_KX_TAG_LEN)] = "";
	char sid_hex[CTRL_HEX_BUF_LEN(CF_SESSION_ID_LEN)] = "";
	size_t n = 0;
	int err;

	if (!auth->aead || !prm)
		return EACCES;
	if (sodium_hex2bin(client_pub, sizeof(client_pub), prm, strlen(prm),
			   NULL, &n, NULL) != 0 || n != sizeof(client_pub))
		return EINVAL;

	randombytes_buf(server_sk, sizeof(server_sk));
	server_sk[0] &= CF_X25519_CLAMP_LOW;
	server_sk[CF_X25519_KEY_LEN - 1u] &= CF_X25519_CLAMP_HIGH;
	server_sk[CF_X25519_KEY_LEN - 1u] |= CF_X25519_SET_BIT;
	if (crypto_scalarmult_curve25519_base(server_pk, server_sk) != 0 ||
	    crypto_scalarmult_curve25519(shared, server_sk, client_pub) != 0)
		return EPROTO;

	randombytes_buf(sid, sizeof(sid));
	memcpy(auth->session.session_id, sid, sizeof(sid));

	if (cf_derive_key(shared, sizeof(shared), sid, CF_LABEL_CTRL_C2S,
			  auth->ctrl_rx) != 0 ||
	    cf_derive_key(shared, sizeof(shared), sid, CF_LABEL_CTRL_S2C,
			  auth->ctrl_tx) != 0 ||
	    cf_derive_key(shared, sizeof(shared), sid, CF_LABEL_AUDIO_C2S,
			  auth->session.audio_rx) != 0 ||
	    cf_derive_key(shared, sizeof(shared), sid, CF_LABEL_AUDIO_S2C,
			  auth->session.audio_tx) != 0)
		return EPROTO;

	auth->kx_ready = true;
	auth->ctrl_rx_seq = 0;
	auth->ctrl_tx_seq = 0;

	if (cf_derive_kx_auth_key((const uint8_t *)auth->password,
				  strlen(auth->password), auth_key) != 0)
		return EPROTO;
	cf_kx_server_tag(auth_key, client_pub, server_pk, tag);

	auth_hex(server_pub_hex, server_pk, sizeof(server_pk));
	auth_hex(tag_hex, tag, sizeof(tag));
	auth_hex(sid_hex, sid, sizeof(sid));

	err = encode_response(resp, 0, tok, sid_hex, server_pub_hex, tag_hex);
	if (err)
		return err;
	resp->pos = NETSTRING_HEADER_SIZE;
	/* The client cannot decrypt yet: the bootstrap reply is plaintext. */
	return tcp_send(tc, resp);
}

static int authenticate(struct ctrl_tcp_auth *auth, struct tcp_conn *tc,
			const char *prm, struct mbuf *resp, const char *tok)
{
	int err;

	if (auth->aead && !auth->kx_ready)
		err = EACCES;
	else if (auth->failed_attempts >= CTRL_AUTH_MAX_FAILURES)
		err = EACCES;
	else if (!password_matches(prm, auth->password)) {
		unsigned shift;
		auth->failed_attempts++;
		auth_guard.failures++;
		shift = auth_guard.failures - 1u;
		if (shift > CTRL_AUTH_BACKOFF_MAX_SHIFT)
			shift = CTRL_AUTH_BACKOFF_MAX_SHIFT;
		auth_guard.block_until = tmr_jiffies() +
			(CTRL_AUTH_BACKOFF_BASE_MS << shift);
		err = EACCES;
	} else {
		auth->authenticated = true;
		auth->failed_attempts = 0;
		auth_guard.failures = 0;
		auth_guard.block_until = 0;
		tmr_cancel(&auth->close_tmr);
		err = 0;
		if (auth->aead && auth->hooks.authenticated)
			auth->hooks.authenticated(auth->arg, &auth->session);
	}

	if (encode_response(resp, err, tok, NULL, NULL, NULL))
		return EPROTO;
	resp->pos = NETSTRING_HEADER_SIZE;
	if (auth_send_frame(auth, tc, resp))
		return EPROTO;

	if (err) {
		/* Deferred teardown: we are inside the netstring callback. */
		if (auth->hooks.deferred_close)
			tmr_start(&auth->close_tmr, CTRL_AUTH_FAIL_CLOSE_MS,
				  auth->hooks.deferred_close, auth->arg);
	}
	return 0;
}

/* ---- commands owned by this layer ---- */

int ctrl_tcp_auth_handle(struct ctrl_tcp_auth *auth, struct tcp_conn *tc,
			 const char *cmd, const char *prm, const char *tok,
			 struct mbuf *resp, bool *handled)
{
	int err;

	*handled = true;

	if (!auth->authenticated) {
		if (str_cmp(cmd, CTRL_CMD_KX_HELLO) == 0) {
			err = kx_hello(auth, tc, prm, resp, tok);
			if (err)
				warning("ctrl_tcp: kx_hello failed (%m)\n", err);
			return 0;
		}
		if (str_cmp(cmd, CTRL_CMD_AUTH) == 0)
			return authenticate(auth, tc, prm, resp, tok);

		if (encode_response(resp, EACCES, tok, NULL, NULL, NULL))
			return EPROTO;
		resp->pos = NETSTRING_HEADER_SIZE;
		(void)auth_send_frame(auth, tc, resp);
		return 0;
	}

	*handled = false;
	return 0;
}

/* ---- lifecycle ---- */

int ctrl_tcp_auth_get_session(const struct ctrl_tcp_auth *auth,
			      struct ctrl_tcp_auth_session *session)
{
	if (!auth || !session || !auth->kx_ready)
		return EINVAL;
	*session = auth->session;
	return 0;
}

bool ctrl_tcp_auth_accept_allowed(const struct ctrl_tcp_auth *auth)
{
	(void)auth;
	return tmr_jiffies() >= auth_guard.block_until;
}

static void auth_clear_state(struct ctrl_tcp_auth *auth)
{
	auth->authenticated = false;
	auth->kx_ready = false;
	auth->failed_attempts = 0;
	auth->ctrl_rx_seq = 0;
	auth->ctrl_tx_seq = 0;
	sodium_memzero(auth->session.session_id,
		       sizeof(auth->session.session_id));
	sodium_memzero(auth->ctrl_tx, sizeof(auth->ctrl_tx));
	sodium_memzero(auth->ctrl_rx, sizeof(auth->ctrl_rx));
	sodium_memzero(auth->session.audio_tx,
		       sizeof(auth->session.audio_tx));
	sodium_memzero(auth->session.audio_rx,
		       sizeof(auth->session.audio_rx));
}

void ctrl_tcp_auth_reset(struct ctrl_tcp_auth *auth)
{
	if (!auth)
		return;
	auth_clear_state(auth);
	if (auth->hooks.reset)
		auth->hooks.reset(auth->arg);
}

void ctrl_tcp_auth_on_accept(struct ctrl_tcp_auth *auth)
{
	if (!auth)
		return;
	tmr_cancel(&auth->close_tmr);
	ctrl_tcp_auth_reset(auth);
	if (auth->hooks.deferred_close)
		tmr_start(&auth->close_tmr, CTRL_AUTH_TIMEOUT_MS,
			  auth->hooks.deferred_close, auth->arg);
}

void ctrl_tcp_auth_on_close(struct ctrl_tcp_auth *auth)
{
	if (!auth)
		return;
	tmr_cancel(&auth->close_tmr);
	ctrl_tcp_auth_reset(auth);
}

static void auth_destructor(void *arg)
{
	struct ctrl_tcp_auth *auth = arg;

	tmr_cancel(&auth->close_tmr);
	auth_clear_state(auth);
	sodium_memzero(auth->password, sizeof(auth->password));
}

int ctrl_tcp_auth_alloc(struct ctrl_tcp_auth **authp,
			const struct ctrl_tcp_auth_hooks *hooks, void *arg)
{
	struct ctrl_tcp_auth *auth;
	struct pl pw = PL_INIT;
	bool aead = false;
	int err = 0;

	if (!authp || !hooks || !hooks->deferred_close)
		return EINVAL;

	auth = mem_zalloc(sizeof(*auth), auth_destructor);
	if (!auth)
		return ENOMEM;
	tmr_init(&auth->close_tmr);
	auth->hooks = *hooks;
	auth->arg = arg;

	if (conf_get(conf_cur(), "ctrl_tcp_pass", &pw) == 0) {
		if (pw.l >= sizeof(auth->password)) {
			warning("ctrl_tcp: ctrl_tcp_pass is too long"
				" (max %zu)\n", sizeof(auth->password) - 1);
			err = EINVAL;
			goto out;
		}
		if (pw.p)
			memcpy(auth->password, pw.p, pw.l);
	}
	(void)conf_get_bool(conf_cur(), "ctrl_tcp_aead", &aead);
	if (aead && auth->password[0] == '\0') {
		warning("ctrl_tcp: ctrl_tcp_pass is required when"
			" ctrl_tcp_aead is enabled\n");
		err = EINVAL;
		goto out;
	}
	if (!aead && auth->password[0] == '\0')
		warning("ctrl_tcp: no ctrl_tcp_pass configured, empty password"
			" is accepted\n");

	if (sodium_init() < 0) {
		warning("ctrl_tcp: sodium_init failed, AEAD disabled\n");
		aead = false;
	}
	auth->aead = aead;

 out:
	if (err)
		auth = mem_deref(auth);
	else
		*authp = auth;
	return err;
}

void ctrl_tcp_auth_free(struct ctrl_tcp_auth *auth)
{
	mem_deref(auth);
}
