/**
 * @file ctrl_tcp.c  TCP control interface using JSON payload
 *
 * Copyright (C) 2018 46 Labs LLC
 */

#include <re.h>
#include <baresip.h>
#include <dlfcn.h>
#include <stdio.h>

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
	int failed_attempts;
	char password[256];
};

static struct ctrl_st *ctrl = NULL;  /* allow only one instance */

static int print_handler(const char *p, size_t size, void *arg)
{
	struct mbuf *mb = arg;

	return mbuf_write_mem(mb, (uint8_t *)p, size);
}


static int encode_response(int cmd_error, struct mbuf *resp, const char *token)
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

	mem_deref(ns);
	mem_deref(tc);
}


static void deferred_close_handler(void *arg)
{
	struct ctrl_st *st = arg;

	conn_teardown(st);
}


static bool command_handler(struct mbuf *mb, void *arg)
{
	struct ctrl_st *st = arg;
	struct mbuf *resp = mbuf_alloc(2048);
	struct re_printf pf = {print_handler, resp};
	struct odict *od = NULL;
	const char *cmd, *prm, *tok;
	char buf[1024];
	int err;

	err = json_decode_odict(&od, 32, (const char*)mb->buf, mb->end, 16);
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

	debug("ctrl_tcp: handle_command:  cmd='%s', params:'%s', token='%s'\n",
	      cmd, prm, tok);

	/* Authentication gate */
	if (!st->authenticated) {
		if (str_cmp(cmd, "auth") != 0) {
			err = EACCES;
			warning("ctrl_tcp: command before auth: %s\n", cmd);
			goto auth_done;
		}
		if (st->failed_attempts >= 5) {
			err = EACCES;
			goto auth_done;
		}
		if (!prm || str_cmp(prm, st->password) != 0) {
			st->failed_attempts++;
			err = EACCES;
			goto auth_done;
		}
		st->authenticated = true;
		st->failed_attempts = 0;
		err = 0;
	auth_done:
		resp->pos = NETSTRING_HEADER_SIZE;
		err = encode_response(err, resp, tok ? tok : NULL);
		if (err) {
			warning("ctrl_tcp: failed to encode response (%m)\n", err);
			goto out;
		}
		resp->pos = NETSTRING_HEADER_SIZE;
		err = tcp_send(st->tc, resp);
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
		uint8_t sid[16], tx[32], rx[32];
		/* generate */
		FILE *f = fopen("/dev/urandom", "rb");
		if (f) {
			fread(sid, 1, 16, f);
			fread(tx, 1, 32, f);
			fread(rx, 1, 32, f);
			fclose(f);
		}
		/* netaudio port */
		uint32_t port = 5000;
		(void)conf_get_u32(conf_cur(), "netaudio_port", &port);
		/* Hand the session keys to netaudio. In a static build the module is
		   linked into the binary, so call it directly; otherwise resolve it
		   from the loaded module. */
		{
#ifdef STATIC
			extern int netaudio_set_session(const uint8_t *, const uint8_t *,
							const uint8_t *, uint16_t);
			(void)netaudio_set_session(sid, tx, rx, (uint16_t)port);
#else
			/* Get module path from config */
			char mod_path[256] = "";
			struct pl pl_path = PL_INIT;
			if (conf_get(conf_cur(), "module_path", &pl_path) == 0) {
				re_snprintf(mod_path, sizeof(mod_path), "%r/netaudio.so", &pl_path);
			} else {
				re_snprintf(mod_path, sizeof(mod_path), "netaudio.so");
			}
			void *h = dlopen(mod_path, RTLD_NOW | RTLD_GLOBAL);
			if (!h) h = dlopen("netaudio.so", RTLD_NOW | RTLD_GLOBAL);
			if (h) {
				typedef int (*set_fn)(const uint8_t*, const uint8_t*, const uint8_t*, uint16_t);
				set_fn fn = (set_fn)dlsym(h, "netaudio_set_session");
				if (fn) fn(sid, tx, rx, (uint16_t)port);
				/* don't dlclose - keep handle open */
			}
#endif
		}
		/* hex encode */
		char sidh[33], txh[65], rxh[65];
		for (int i = 0; i < 16; i++) snprintf(sidh + i*2, 3, "%02x", sid[i]);
		for (int i = 0; i < 32; i++) snprintf(txh + i*2, 3, "%02x", tx[i]);
		for (int i = 0; i < 32; i++) snprintf(rxh + i*2, 3, "%02x", rx[i]);
		sidh[32] = 0; txh[64] = 0; rxh[64] = 0;

		struct odict *od2 = NULL;
		odict_alloc(&od2, 8);
		odict_entry_add(od2, "response", ODICT_BOOL, true);
		odict_entry_add(od2, "ok", ODICT_BOOL, true);
		odict_entry_add(od2, "session_id", ODICT_STRING, sidh);
		/* client's tx = server's rx; client's rx = server's tx */
		odict_entry_add(od2, "session_key_tx", ODICT_STRING, rxh);
		odict_entry_add(od2, "session_key_rx", ODICT_STRING, txh);
		odict_entry_add(od2, "udp_port", ODICT_INT, (int)port);
		if (tok) odict_entry_add(od2, "token", ODICT_STRING, tok);

		mbuf_reset(resp);
		mbuf_init(resp);
		resp->pos = NETSTRING_HEADER_SIZE;
		struct re_printf pf2 = {print_handler, resp};
		json_encode_odict(&pf2, od2);
		mem_deref(od2);

		resp->pos = NETSTRING_HEADER_SIZE;
		info("ctrl_tcp: sending get_audio_session response");
		err = tcp_send(st->tc, resp);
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
		odict_alloc(&od3, 8);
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
		json_encode_odict(&pf3, od3);
		mem_deref(od3);

		resp->pos = NETSTRING_HEADER_SIZE;
		err = tcp_send(st->tc, resp);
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

	err = encode_response(err, resp, tok ? tok : NULL);
	if (err) {
		warning("ctrl_tcp: failed to encode response (%m)\n", err);
		goto out;
	}

	resp->pos = NETSTRING_HEADER_SIZE;
	err = tcp_send(st->tc, resp);
	if (err) {
		warning("ctrl_tcp: failed to send the response (%m)\n", err);
	}

 out:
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
		err = tcp_send(st->tc, buf);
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

	err = tcp_send(st->tc, buf);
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
	int err;

	if (conf_get_sa(conf_cur(), "ctrl_tcp_listen", &laddr)) {
		sa_set_str(&laddr, "0.0.0.0", CTRL_PORT);
	}

	err = ctrl_alloc(&ctrl, &laddr);
	if (err)
		return err;

	(void)conf_get_str(conf_cur(), "ctrl_tcp_pass", ctrl->password,
			   sizeof(ctrl->password));
	if (err)
		return err;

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
