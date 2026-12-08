/**
 * @file ctrl_tcp.c  TCP control interface using JSON payload
 *
 * Copyright (C) 2018 46 Labs LLC
 */

#include <re.h>
#include <baresip.h>
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

#include <crypto_frame.h>

#include "tcp_netstring.h"


/**
 * @defgroup ctrl_tcp ctrl_tcp
 *
 * Communication channel to control and monitor Baresip via JSON messages.
 *
 * It receives commands to be executed, sends back command responses and
 * notifies about events.
 *
 * Command message parameters:
 *
 * - command : Command to be executed.
 * - params  : Command parameters.
 * - token   : Optional. Included in the response if present.
 *
 * Command message example:
 *
 \verbatim
 {
  "command" : "dial",
  "params"  : "sip:alice@atlanta.com",
  "token"   : "qwerasdf"
 }
 \endverbatim
 *
 *
 * Response message parameters:
 *
 * - response : true. Identifies the message type.
 * - ok:      : true/false. Indicates whether the command execution succeeded.
 * - data     : Baresip response to the related command execution.
 * - token    : Present if it was included in the related command request.
 *
 * Response message example:
 *
 \verbatim
 {
  "response" : true,
  "ok"       : true,
  "data"     : "",
  "token"    : "qwerasdf"
 }
 \endverbatim
 *
 *
 * Event message parameters:
 *
 * - event     : true. Identifies the message type.
 * - class     : Event class.
 * - type      : Event ID.
 * - param     : Specific event information.
 *
 * Apart from the above, events may contain additional parameters.
 *
 * Event message example:
 *
 \verbatim
 {
  "event"      : "true",
  "class"      : "call",
  "type"       : "CALL_CLOSED",
  "param"      : "Connection reset by peer",
  "accountaor" : "sip:alice@atlanta.com",
  "direction"  : "incoming",
  "peeruri"    : "sip:bob@biloxy.com",
  "id"         : "73a12546589651f8"
 }
 \endverbatim
 *
 *
 * Sample config:
 *
 \verbatim
  ctrl_tcp_listen     0.0.0.0:4444         # IP-address and port to listen on
 \endverbatim
 */


enum {CTRL_PORT = 4444};

struct ctrl_st {
	struct tcp_sock *ts;
	struct tcp_conn *tc;
	struct netstring *ns;
	struct tmr close_tmr;   /* deferred teardown (see conn_teardown) */
	bool authenticated;
	bool aead;              /* ctrl_tcp_aead config option */
	bool kx_ready;          /* X25519 bootstrap completed */
	int failed_attempts;
	char password[256];

	/* AEAD session: keys derived from the X25519 shared secret + session_id */
	uint8_t session_id[CF_SESSION_ID_LEN];
	uint8_t ctrl_tx[CF_KEY_LEN];   /* server -> client (ctrl_s2c) */
	uint8_t ctrl_rx[CF_KEY_LEN];   /* client -> server (ctrl_c2s) */
	uint8_t audio_tx[CF_KEY_LEN];  /* server -> client (audio_s2c) */
	uint8_t audio_rx[CF_KEY_LEN];  /* client -> server (audio_c2s) */
	uint64_t ctrl_rx_seq;          /* strictly increasing client seq */
	uint64_t ctrl_tx_seq;          /* server seq counter */
};

static struct ctrl_st *ctrl = NULL;  /* allow only one instance */

/* Failed-auth throttle, shared across connections: a new TCP connection
 * replaces the old one, so a per-connection counter alone is no limit. */
static struct {
	unsigned failures;
	uint64_t block_until;   /* tmr_jiffies() based, milliseconds */
} auth_guard;

static bool password_matches(const char *given, const char *expected)
{
	size_t glen = given ? strlen(given) : 0;
	size_t elen = strlen(expected);

	/* The length is not secret; the comparison is constant time. */
	if (glen != elen)
		return false;
	return sodium_memcmp(given, expected, elen) == 0;
}


static int print_handler(const char *p, size_t size, void *arg)
{
	struct mbuf *mb = arg;

	return mbuf_write_mem(mb, (uint8_t *)p, size);
}


static int encode_response(int cmd_error, struct mbuf *resp, const char *token,
			   const char *session_id, const char *kx_pub,
			   const char *kx_tag)
{
	struct re_printf pf = {print_handler, resp};
	struct odict *od = NULL;
	char *buf = NULL;
	char m[256];
	int err;

	/* Empty response. */
	if (resp->pos == NETSTRING_HEADER_SIZE)
	{
		buf = mem_alloc(1, NULL);
		buf[0] = '\0';
	}
	else
	{
		resp->pos = NETSTRING_HEADER_SIZE;
		err = mbuf_strdup(resp, &buf,
			resp->end - NETSTRING_HEADER_SIZE);
		if (err)
			return err;
	}

	err = odict_alloc(&od, 8);
	if (err)
		return err;

	err |= odict_entry_add(od, "response", ODICT_BOOL, true);
	err |= odict_entry_add(od, "ok", ODICT_BOOL, (bool)!cmd_error);

	if (cmd_error && str_len(buf) == 0)
		err |= odict_entry_add(od, "data", ODICT_STRING,
			str_error(cmd_error, m, sizeof(m)));
	else
		err |= odict_entry_add(od, "data", ODICT_STRING, buf);

	if (token)
		err |= odict_entry_add(od, "token", ODICT_STRING, token);
	if (session_id)
		err |= odict_entry_add(od, "session_id", ODICT_STRING,
				       session_id);
	if (kx_pub)
		err |= odict_entry_add(od, "kx_pub", ODICT_STRING, kx_pub);
	if (kx_tag)
		err |= odict_entry_add(od, "kx_tag", ODICT_STRING, kx_tag);

	if (err)
		goto out;

	mbuf_reset(resp);
	mbuf_init(resp);
	resp->pos = NETSTRING_HEADER_SIZE;

	err = json_encode_odict(&pf, od);
	if (err)
		warning("ctrl_tcp: failed to encode response JSON (%m)\n",
			err);

 out:
	mem_deref(buf);
	mem_deref(od);

	return err;
}


/*
 * Tear down the current connection safely.
 *
 * This MUST NEVER be called from within a recv/send helper callback
 * (i.e. from command_handler), because the netstring object is executing
 * on the stack at that point; freeing it there is a use-after-free that
 * corrupts the TCP read loop.  Call it from the main loop (e.g. a timer)
 * or from the accept callback instead.
 *
 * We clear st->tc/st->ns before dropping the references so that any
 * re-entrant tcp_close_handler sees NULL and does not double-deref.
 */
static void conn_teardown(struct ctrl_st *st)
{
	struct netstring *ns = st->ns;
	struct tcp_conn *tc = st->tc;

	st->ns = NULL;
	st->tc = NULL;
	st->authenticated = false;
	st->kx_ready = false;
	st->ctrl_rx_seq = 0;
	st->ctrl_tx_seq = 0;

	mem_deref(ns);
	mem_deref(tc);
}


static void deferred_close_handler(void *arg)
{
	struct ctrl_st *st = arg;

	conn_teardown(st);
}


/** Install the far-end audio keys into the netaudio module (static or dlopen). */
static void ctrl_install_audio_session_with_keys(struct ctrl_st *st,
						  const uint8_t sid[CF_SESSION_ID_LEN],
						  const uint8_t tx[CF_KEY_LEN],
						  const uint8_t rx[CF_KEY_LEN],
						  uint16_t port)
{
	(void)st;

#ifdef STATIC
	extern int netaudio_set_session(const uint8_t *, const uint8_t *,
					const uint8_t *, uint16_t);
	(void)netaudio_set_session(sid, tx, rx, port);
#else
	char mod_path[256] = "";
	struct pl pl_path = PL_INIT;
	if (conf_get(conf_cur(), "module_path", &pl_path) == 0)
		re_snprintf(mod_path, sizeof(mod_path), "%r/netaudio.so", &pl_path);
	else
		re_snprintf(mod_path, sizeof(mod_path), "netaudio.so");
	void *h = dlopen(mod_path, RTLD_NOW | RTLD_LOCAL);
	if (!h)
		h = dlopen("netaudio.so", RTLD_NOW | RTLD_LOCAL);
	if (h) {
		typedef int (*set_fn)(const uint8_t *, const uint8_t *,
				      const uint8_t *, uint16_t);
		set_fn fn = NULL;
		void *sym = dlsym(h, "netaudio_set_session");
		/* Avoid the pedantic object-to-function-pointer cast. */
		if (sym)
			memcpy(&fn, &sym, sizeof(fn));
		if (fn)
			fn(sid, tx, rx, port);
		/* don't dlclose - keep handle open */
	}
#endif
}

static void ctrl_install_audio_session(struct ctrl_st *st)
{
	uint32_t port = CF_DEFAULT_PORT;
	(void)conf_get_u32(conf_cur(), "netaudio_port", &port);
	ctrl_install_audio_session_with_keys(st, st->session_id,
					     st->audio_tx, st->audio_rx,
					     (uint16_t)port);
}

static void ctrl_hex(char *out, const uint8_t *in, size_t len)
{
	for (size_t i = 0; i < len; i++)
		snprintf(out + i * 2u, 3, "%02x", in[i]);
}

/**
 * X25519 bootstrap. The request only carries the client's ephemeral public
 * key. The reply carries the server's public key, a fresh session id and an
 * HMAC (keyed by the password) so the client can authenticate the server
 * before sending the password inside the encrypted channel.
 */
static int ctrl_kx_hello(struct ctrl_st *st, const char *prm,
			 struct mbuf *resp, const char *tok)
{
	uint8_t client_pub[CF_KX_PUB_LEN];
	uint8_t server_sk[CF_KEY_LEN], server_pk[CF_KX_PUB_LEN];
	uint8_t shared[CF_KEY_LEN];
	uint8_t sid[CF_SESSION_ID_LEN];
	uint8_t auth_key[CF_KEY_LEN];
	uint8_t tag[CF_KX_TAG_LEN];
	char server_pub_hex[CF_KX_PUB_LEN * 2u + 1u] = "";
	char tag_hex[CF_KX_TAG_LEN * 2u + 1u] = "";
	char sid_hex[CF_SESSION_ID_LEN * 2u + 1u] = "";
	size_t n = 0;
	int err;

	if (!st->aead || !prm)
		return EACCES;
	if (sodium_hex2bin(client_pub, sizeof(client_pub), prm, strlen(prm),
			   NULL, &n, NULL) != 0 || n != sizeof(client_pub))
		return EINVAL;

	randombytes_buf(server_sk, sizeof(server_sk));
	server_sk[0] &= 248;
	server_sk[31] &= 127;
	server_sk[31] |= 64;
	if (crypto_scalarmult_curve25519_base(server_pk, server_sk) != 0 ||
	    crypto_scalarmult_curve25519(shared, server_sk, client_pub) != 0)
		return EPROTO;

	randombytes_buf(sid, sizeof(sid));
	memcpy(st->session_id, sid, sizeof(sid));

	if (cf_derive_key(shared, sizeof(shared), sid, CF_LABEL_CTRL_C2S,
			  st->ctrl_rx) != 0 ||
	    cf_derive_key(shared, sizeof(shared), sid, CF_LABEL_CTRL_S2C,
			  st->ctrl_tx) != 0 ||
	    cf_derive_key(shared, sizeof(shared), sid, CF_LABEL_AUDIO_C2S,
			  st->audio_rx) != 0 ||
	    cf_derive_key(shared, sizeof(shared), sid, CF_LABEL_AUDIO_S2C,
			  st->audio_tx) != 0)
		return EPROTO;

	st->kx_ready = true;
	st->ctrl_rx_seq = 0;
	st->ctrl_tx_seq = 0;

	if (cf_derive_kx_auth_key((const uint8_t *)st->password,
				  strlen(st->password), auth_key) != 0)
		return EPROTO;
	cf_kx_server_tag(auth_key, client_pub, server_pk, tag);

	ctrl_hex(server_pub_hex, server_pk, sizeof(server_pk));
	ctrl_hex(tag_hex, tag, sizeof(tag));
	ctrl_hex(sid_hex, sid, sizeof(sid));

	resp->pos = NETSTRING_HEADER_SIZE;
	err = encode_response(0, resp, tok, sid_hex, server_pub_hex, tag_hex);
	if (err)
		return err;
	resp->pos = NETSTRING_HEADER_SIZE;
	return tcp_send(st->tc, resp);
}

/** Send an mbuf whose payload is JSON (or already encrypted when AEAD is on). */
static int ctrl_send_frame(struct ctrl_st *st, struct mbuf *mb)
{
	const uint8_t *plain;
	size_t plainlen, flen, outlen;
	uint8_t *fbuf;
	struct mbuf *out;
	int err;

	if (!st->aead || !st->kx_ready)
		return tcp_send(st->tc, mb);

	plain = mbuf_buf(mb);
	plainlen = mbuf_get_left(mb);
	flen = plainlen + CF_HEADER_LEN + CF_TAG_LEN;
	fbuf = mem_alloc(flen, NULL);
	if (!fbuf)
		return ENOMEM;

	err = cf_encrypt(st->ctrl_tx, st->session_id, ++st->ctrl_tx_seq, 0,
			 plain, plainlen, fbuf, flen, &outlen);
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
		err = tcp_send(st->tc, out);
	}
	mem_deref(out);

 out:
	mem_deref(fbuf);
	return err;
}

/** Decrypt a netstring payload into plain JSON (AEAD mode only). */
static int ctrl_decrypt_frame(struct ctrl_st *st, struct mbuf *mb,
			      struct mbuf *dec)
{
	const uint8_t *payload = mbuf_buf(mb);
	size_t len = mbuf_get_left(mb);
	uint8_t *pt = mem_alloc(len, NULL);
	size_t ptlen = 0;
	uint64_t seq = 0, ts = 0;
	int err;

	if (!pt)
		return ENOMEM;

	err = cf_decrypt(st->ctrl_rx, st->session_id, payload, len,
			 &seq, &ts, pt, len, &ptlen);
	if (err || seq <= st->ctrl_rx_seq) {
		mem_deref(pt);
		return EPROTO;
	}
	st->ctrl_rx_seq = seq;

	// `dec` was freshly allocated by the caller; just rewind it. Calling
	// mbuf_init() here would overwrite the struct and leak its buffer.
	dec->pos = 0;
	dec->end = 0;
	err = mbuf_write_mem(dec, pt, ptlen);
	if (!err)
		err = mbuf_write_u8(dec, 0);
	dec->pos = 0;
	mem_deref(pt);
	return err;
}


static bool command_handler(struct mbuf *mb, void *arg)
{
	struct ctrl_st *st = arg;
	struct mbuf *resp = mbuf_alloc(2048);
	struct mbuf *dec = NULL;
	struct re_printf pf = {print_handler, resp};
	struct odict *od = NULL;
	const char *cmd, *prm, *tok;
	char buf[1024];
	int err;

	if (st->aead && st->kx_ready) {
		dec = mbuf_alloc(2048);
		if (!dec) {
			err = ENOMEM;
			goto out;
		}
		err = ctrl_decrypt_frame(st, mb, dec);
		if (err) {
			warning("ctrl_tcp: decrypt failed (%m)\n", err);
			goto out;
		}
		mb = dec;
	}

	err = json_decode_odict(&od, 32, (const char *)mb->buf, mb->end, 16);
	if (err) {
		warning("ctrl_tcp: failed to decode JSON (%m)\n", err);
		goto out;
	}

	cmd = odict_string(od, "command");
	prm = odict_string(od, "params");
	tok = odict_string(od, "token");
	if (!cmd) {
		warning("ctrl_tcp: missing json entries\n");
		goto out;
	}

	if (str_cmp(cmd, "auth") == 0)
		debug("ctrl_tcp: handle_command:  cmd='%s', params:<redacted>,"
		      " token='%s'\n", cmd, tok);
	else
		debug("ctrl_tcp: handle_command:  cmd='%s', params:'%s',"
		      " token='%s'\n", cmd, prm, tok);

	/* X25519 bootstrap (plaintext): must run before authentication. */
	if (!st->authenticated && str_cmp(cmd, "kx_hello") == 0) {
		err = ctrl_kx_hello(st, prm, resp, tok);
		goto out;
	}

	/* Authentication gate */
	if (!st->authenticated) {
		if (str_cmp(cmd, "auth") != 0) {
			err = EACCES;
			warning("ctrl_tcp: command before auth: %s\n", cmd);
			goto auth_done;
		}
		if (st->aead && !st->kx_ready) {
			err = EACCES;
			goto auth_done;
		}
		if (st->failed_attempts >= 5) {
			err = EACCES;
			goto auth_done;
		}
		if (!password_matches(prm, st->password)) {
			unsigned shift;
			st->failed_attempts++;
			auth_guard.failures++;
			shift = auth_guard.failures - 1u;
			if (shift > 4)
				shift = 4;
			auth_guard.block_until = tmr_jiffies() +
				(500u << shift);  /* 0.5 s .. 8 s */
			err = EACCES;
			goto auth_done;
		}
		st->authenticated = true;
		st->failed_attempts = 0;
		auth_guard.failures = 0;
		auth_guard.block_until = 0;
		err = 0;
		/* Only a client that proved knowledge of the password may
		   receive or inject call audio. Legacy mode installs the
		   random keys when get_audio_session is handled. */
		if (st->aead)
			ctrl_install_audio_session(st);
	auth_done:
		resp->pos = NETSTRING_HEADER_SIZE;
		err = encode_response(err, resp, tok ? tok : NULL, NULL, NULL,
				      NULL);
		if (err) {
			warning("ctrl_tcp: failed to encode response (%m)\n", err);
			goto out;
		}
		resp->pos = NETSTRING_HEADER_SIZE;
		/* Once the X25519 bootstrap is done, even the auth response is
		   encrypted. Plaintext is only used in legacy mode. */
		err = ctrl_send_frame(st, resp);
		if (err) {
			warning("ctrl_tcp: failed to send the response (%m)\n", err);
		}
		if (!st->authenticated) {
			/*
			 * Auth failed.  Do NOT free st->tc/st->ns here:
			 * we are running inside the netstring recv
			 * callback, and destroying those objects inline
			 * is a use-after-free that segfaults the TCP
			 * read loop.  Defer the teardown to the main
			 * loop via a short timer.
			 */
			tmr_start(&st->close_tmr, 1,
				  deferred_close_handler, st);
		}
		goto out;
	}

	if (str_cmp(cmd, "get_audio_session") == 0) {
		uint32_t port = CF_DEFAULT_PORT;
		uint32_t tcp_port = 0;
		uint8_t sid[CF_SESSION_ID_LEN];
		char sidh[CF_SESSION_ID_LEN * 2u + 1u] = "";
		char txh[CF_KEY_LEN * 2u + 1u] = "", rxh[CF_KEY_LEN * 2u + 1u] = "";

		(void)conf_get_u32(conf_cur(), "netaudio_port", &port);
		(void)conf_get_u32(conf_cur(), "netaudio_tcp_port", &tcp_port);

		if (st->aead) {
			/* Keys were derived at auth time; never put them on the wire. */
			memcpy(sid, st->session_id, CF_SESSION_ID_LEN);
		}
		else {
			/* Legacy mode: random keys, sent as hex in the clear. */
			uint8_t tx[CF_KEY_LEN], rx[CF_KEY_LEN];
			randombytes_buf(sid, CF_SESSION_ID_LEN);
			randombytes_buf(tx, CF_KEY_LEN);
			randombytes_buf(rx, CF_KEY_LEN);
			ctrl_install_audio_session_with_keys(st, sid, tx, rx,
							     (uint16_t)port);
			for (unsigned int i = 0; i < CF_KEY_LEN; i++) {
				snprintf(txh + i * 2u, 3, "%02x", tx[i]);
				snprintf(rxh + i * 2u, 3, "%02x", rx[i]);
			}
		}

		for (unsigned int i = 0; i < CF_SESSION_ID_LEN; i++)
			snprintf(sidh + i * 2u, 3, "%02x", sid[i]);

		struct odict *od2 = NULL;
		err = odict_alloc(&od2, 8);
		if (err)
			goto out;
		odict_entry_add(od2, "response", ODICT_BOOL, true);
		odict_entry_add(od2, "ok", ODICT_BOOL, true);
		odict_entry_add(od2, "session_id", ODICT_STRING, sidh);
		if (!st->aead) {
			/* client's tx = server's rx; client's rx = server's tx */
			odict_entry_add(od2, "session_key_tx", ODICT_STRING, rxh);
			odict_entry_add(od2, "session_key_rx", ODICT_STRING, txh);
		}
		odict_entry_add(od2, "udp_port", ODICT_INT, (int)port);
		odict_entry_add(od2, "tcp_port", ODICT_INT, (int)tcp_port);
		if (tok) odict_entry_add(od2, "token", ODICT_STRING, tok);

		mbuf_reset(resp);
		mbuf_init(resp);
		resp->pos = NETSTRING_HEADER_SIZE;
		struct re_printf pf2 = {print_handler, resp};
		err = json_encode_odict(&pf2, od2);
		mem_deref(od2);
		if (err)
			goto out;

		resp->pos = NETSTRING_HEADER_SIZE;
		info("ctrl_tcp: sending get_audio_session response");
		err = ctrl_send_frame(st, resp);
		goto out;
	}

	/*
	 * Report the current call state so that a freshly (re)connected
	 * control client can resynchronise its UI (e.g. restore the Hangup
	 * button when a call is already in progress).
	 */
	if (str_cmp(cmd, "get_call_state") == 0) {
		const struct call *active = NULL;
		struct le *ule;

		for (ule = list_head(uag_list()); ule && !active; ule = ule->next) {
			const struct ua *ua = ule->data;
			struct le *cle;
			for (cle = list_head(ua_calls(ua)); cle; cle = cle->next) {
				const struct call *call = cle->data;
				switch (call_state(call)) {
				case CALL_STATE_IDLE:
				case CALL_STATE_TERMINATED:
				case CALL_STATE_UNKNOWN:
					continue;
				default:
					active = call;
					break;
				}
				if (active)
					break;
			}
		}

		struct odict *od3 = NULL;
		err = odict_alloc(&od3, 8);
		if (err)
			goto out;
		odict_entry_add(od3, "response", ODICT_BOOL, true);
		odict_entry_add(od3, "ok", ODICT_BOOL, true);
		odict_entry_add(od3, "has_call", ODICT_BOOL, active != NULL);
		if (active) {
			const char *stn = call_statename(active);
			const char *peer = call_peeruri(active);
			const char *cid = call_id(active);
			odict_entry_add(od3, "call_state", ODICT_STRING,
					stn ? stn : "UNKNOWN");
			odict_entry_add(od3, "call_incoming", ODICT_BOOL,
					call_state(active) == CALL_STATE_INCOMING);
			odict_entry_add(od3, "on_hold", ODICT_BOOL,
					call_is_onhold(active));
			if (peer)
				odict_entry_add(od3, "peeruri", ODICT_STRING, peer);
			if (cid)
				odict_entry_add(od3, "call_id", ODICT_STRING, cid);
		}
		if (tok)
			odict_entry_add(od3, "token", ODICT_STRING, tok);

		mbuf_reset(resp);
		mbuf_init(resp);
		resp->pos = NETSTRING_HEADER_SIZE;
		struct re_printf pf3 = {print_handler, resp};
		err = json_encode_odict(&pf3, od3);
		mem_deref(od3);
		if (err)
			goto out;

		resp->pos = NETSTRING_HEADER_SIZE;
		err = ctrl_send_frame(st, resp);
		goto out;
	}

	re_snprintf(buf, sizeof(buf), "%s%s%s", cmd, prm ? " " : "", prm);

	resp->pos = NETSTRING_HEADER_SIZE;

	/* Relay message to long commands */
	err = cmd_process_long(baresip_commands(),
			       buf,
			       str_len(buf),
			       &pf, NULL);
	if (err) {
		warning("ctrl_tcp: error processing command (%m)\n", err);
	}

	err = encode_response(err, resp, tok ? tok : NULL, NULL, NULL, NULL);
	if (err) {
		warning("ctrl_tcp: failed to encode response (%m)\n", err);
		goto out;
	}

	resp->pos = NETSTRING_HEADER_SIZE;
	err = ctrl_send_frame(st, resp);
	if (err) {
		warning("ctrl_tcp: failed to send the response (%m)\n", err);
	}

 out:
	mem_deref(dec);
	mem_deref(resp);
	mem_deref(od);

	return true;  /* always handled */
}


static void tcp_close_handler(int err, void *arg)
{
	struct ctrl_st *st = arg;

	(void)err;

	conn_teardown(st);
}


static void tcp_conn_handler(const struct sa *peer, void *arg)
{
	struct ctrl_st *st = arg;

	(void)peer;

	/* Cancel any pending deferred close from a previous connection */
	tmr_cancel(&st->close_tmr);

	if (tmr_jiffies() < auth_guard.block_until) {
		/* Too many recent failures: accept and close immediately so the
		   peer gets a clean TCP teardown instead of a connection reset. */
		struct tcp_conn *tc = NULL;
		info("ctrl_tcp: rejecting connection during auth backoff\n");
		if (tcp_accept(&tc, st->ts, NULL, NULL, NULL, NULL) == 0)
			mem_deref(tc);
		return;
	}

	/* only one connection allowed */
	conn_teardown(st);

	st->failed_attempts = 0;

	(void)tcp_accept(&st->tc, st->ts, NULL, NULL, tcp_close_handler, st);
	(void)netstring_insert(&st->ns, st->tc, 0, command_handler, st);
}


/*
 * Relay UA events
 */
static void event_handler(enum bevent_ev ev, struct bevent *event, void *arg)
{
	struct ctrl_st *st = arg;
	struct mbuf *buf = mbuf_alloc(1024);
	struct re_printf pf = {print_handler, buf};
	struct odict *od = NULL;
	int err;
	(void)ev;

	buf->pos = NETSTRING_HEADER_SIZE;

	err = odict_alloc(&od, 8);
	if (err)
		return;

	err = odict_entry_add(od, "event", ODICT_BOOL, true);
	err |= bevent_odict_encode(od, event);
	if (err) {
		warning("ctrl_tcp: failed to encode event (%m)\n", err);
		goto out;
	}

	err = json_encode_odict(&pf, od);
	if (err) {
		warning("ctrl_tcp: failed to encode event JSON (%m)\n", err);
		goto out;
	}

	if (st->authenticated && st->tc) {
		buf->pos = NETSTRING_HEADER_SIZE;
		err = ctrl_send_frame(st, buf);
		if (err) {
			warning("ctrl_tcp: failed to send event (%m)\n", err);
		}
	}

 out:
	mem_deref(buf);
	mem_deref(od);
}


static void message_handler(struct ua *ua, const struct pl *peer,
			    const struct pl *ctype,
			    struct mbuf *body, void *arg)
{
	struct ctrl_st *st = arg;
	struct mbuf *buf = mbuf_alloc(1024);
	struct re_printf pf = {print_handler, buf};
	struct odict *od = NULL;
	int err;

	buf->pos = NETSTRING_HEADER_SIZE;

	err = odict_alloc(&od, 8);
	if (err)
		return;

	err  = odict_entry_add(od, "message", ODICT_BOOL, true);
	err |= message_encode_dict(od, ua_account(ua), peer, ctype, body);
	if (err) {
		warning("ctrl_tcp: failed to encode message (%m)\n", err);
		goto out;
	}

	err = json_encode_odict(&pf, od);
	if (err) {
		warning("ctrl_tcp: failed to encode event JSON (%m)\n", err);
		goto out;
	}

	buf->pos = NETSTRING_HEADER_SIZE;
	if (!st->authenticated || !st->tc)
		goto out;

	err = ctrl_send_frame(st, buf);
	if (err) {
		warning("ctrl_tcp: failed to send the SIP message (%m)\n",
			err);
	}

out:
	mem_deref(buf);
	mem_deref(od);
}


static void ctrl_destructor(void *arg)
{
	struct ctrl_st *st = arg;

	tmr_cancel(&st->close_tmr);
	sodium_memzero(st->password, sizeof(st->password));
	sodium_memzero(st->session_id, sizeof(st->session_id));
	sodium_memzero(st->ctrl_tx, sizeof(st->ctrl_tx));
	sodium_memzero(st->ctrl_rx, sizeof(st->ctrl_rx));
	sodium_memzero(st->audio_tx, sizeof(st->audio_tx));
	sodium_memzero(st->audio_rx, sizeof(st->audio_rx));
	mem_deref(st->tc);
	mem_deref(st->ts);
	mem_deref(st->ns);
}


static int ctrl_alloc(struct ctrl_st **stp, const struct sa *laddr)
{
	struct ctrl_st *st;
	int err;

	if (!stp)
		return EINVAL;

	st = mem_zalloc(sizeof(*st), ctrl_destructor);
	if (!st)
		return ENOMEM;

	tmr_init(&st->close_tmr);

	err = tcp_listen(&st->ts, laddr, tcp_conn_handler, st);
	if (err) {
		warning("ctrl_tcp: failed to listen on TCP %J (%m)\n",
			laddr, err);
		goto out;
	}

	debug("ctrl_tcp: TCP socket listening on %J\n", laddr);

 out:
	if (err)
		mem_deref(st);
	else
		*stp = st;

	return err;
}


static int ctrl_init(void)
{
	struct sa laddr;
	char password[sizeof(ctrl->password)] = "";
	bool aead = false;
	int err;

	if (conf_get_sa(conf_cur(), "ctrl_tcp_listen", &laddr)) {
		sa_set_str(&laddr, "0.0.0.0", CTRL_PORT);
	}

	(void)conf_get_str(conf_cur(), "ctrl_tcp_pass", password,
			   sizeof(password));
	(void)conf_get_bool(conf_cur(), "ctrl_tcp_aead", &aead);
	if (aead && password[0] == '\0') {
		warning("ctrl_tcp: ctrl_tcp_pass is required when"
			" ctrl_tcp_aead is enabled\n");
		return EINVAL;
	}
	if (!aead && password[0] == '\0')
		warning("ctrl_tcp: no ctrl_tcp_pass configured, empty password"
			" is accepted\n");
	/* Needed for AEAD, the constant-time compare and randombytes_buf(). */
	if (sodium_init() < 0) {
		warning("ctrl_tcp: sodium_init failed, AEAD disabled\n");
		aead = false;
	}

	err = ctrl_alloc(&ctrl, &laddr);
	if (err)
		return err;

	memcpy(ctrl->password, password, sizeof(password));
	ctrl->aead = aead;
	sodium_memzero(password, sizeof(password));

	err = bevent_register(event_handler, ctrl);
	if (err)
		return err;

	err = message_listen(baresip_message(), message_handler, ctrl);
	if (err)
		return err;

	return 0;
}


static int ctrl_close(void)
{
	bevent_unregister(event_handler);
	message_unlisten(baresip_message(), message_handler);
	ctrl = mem_deref(ctrl);

	return 0;
}


const struct mod_export DECL_EXPORTS(ctrl_tcp) = {
	"ctrl_tcp",
	"application",
	ctrl_init,
	ctrl_close
};
