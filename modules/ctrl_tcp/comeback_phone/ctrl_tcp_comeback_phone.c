/**
 * @file ctrl_tcp_comeback_phone.c  Composition for fork-specific ctrl_tcp behaviour
 *
 * Owns the auth and audio contexts and routes fork-specific commands to them.
 * ctrl_tcp.c calls this file through a small hook surface; auth and audio do
 * not depend on ctrl_tcp.c internals.
 */

#include <string.h>

#include <re.h>
#include <baresip.h>

#include "comeback_phone/ctrl_tcp_comeback_phone.h"
#include "ctrl_tcp_auth.h"
#include "ctrl_tcp_audio.h"
#include "tcp_netstring.h"

#define CTRL_COMEBACK_PHONE_CMD_GET_AUDIO_SESSION "get_audio_session"
#define CTRL_COMEBACK_PHONE_CMD_GET_CALL_STATE "get_call_state"
#define CTRL_COMEBACK_PHONE_KEY_RESPONSE "response"
#define CTRL_COMEBACK_PHONE_KEY_OK "ok"
#define CTRL_COMEBACK_PHONE_KEY_TOKEN "token"
#define CTRL_COMEBACK_PHONE_KEY_HAS_CALL "has_call"
#define CTRL_COMEBACK_PHONE_KEY_CALL_STATE "call_state"
#define CTRL_COMEBACK_PHONE_KEY_CALL_INCOMING "call_incoming"
#define CTRL_COMEBACK_PHONE_KEY_ON_HOLD "on_hold"
#define CTRL_COMEBACK_PHONE_KEY_PEERURI "peeruri"
#define CTRL_COMEBACK_PHONE_KEY_CALL_ID "call_id"
#define CTRL_COMEBACK_PHONE_ODICT_SIZE 8

struct ctrl_tcp_comeback_phone {
	struct ctrl_tcp_auth *auth;
	struct ctrl_tcp_audio *audio;
	void (*deferred_close)(void *arg);
	void *close_arg;
};

/* ---- auth hooks ---- */

static void comeback_phone_on_authenticated(
	void *arg, const struct ctrl_tcp_auth_session *session)
{
	struct ctrl_tcp_comeback_phone *custom = arg;

	ctrl_tcp_audio_install(custom->audio, session);
}

static void comeback_phone_on_reset(void *arg)
{
	struct ctrl_tcp_comeback_phone *custom = arg;

	ctrl_tcp_audio_reset(custom->audio);
}

static void comeback_phone_on_deferred_close(void *arg)
{
	struct ctrl_tcp_comeback_phone *custom = arg;

	if (custom->deferred_close)
		custom->deferred_close(custom->close_arg);
}

/* ---- custom response helpers ---- */

static int custom_print_handler(const char *p, size_t size, void *arg)
{
	struct mbuf *mb = arg;

	return mbuf_write_mem(mb, (uint8_t *)p, size);
}

static int custom_encode_to_mbuf(struct mbuf *mb, struct odict *od)
{
	struct re_printf pf = {custom_print_handler, mb};

	mbuf_reset(mb);
	mb->pos = NETSTRING_HEADER_SIZE;
	return json_encode_odict(&pf, od);
}

static int comeback_phone_get_call_state(struct ctrl_tcp_comeback_phone *custom,
				 struct tcp_conn *tc, struct mbuf *resp,
				 const char *tok)
{
	const struct call *active = NULL;
	struct le *ule;
	struct odict *od = NULL;
	int err;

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

	err = odict_alloc(&od, CTRL_COMEBACK_PHONE_ODICT_SIZE);
	if (err)
		return err;
	err |= odict_entry_add(od, CTRL_COMEBACK_PHONE_KEY_RESPONSE, ODICT_BOOL, true);
	err |= odict_entry_add(od, CTRL_COMEBACK_PHONE_KEY_OK, ODICT_BOOL, true);
	err |= odict_entry_add(od, CTRL_COMEBACK_PHONE_KEY_HAS_CALL, ODICT_BOOL,
			       active != NULL);
	if (active) {
		const char *st = call_statename(active);
		const char *peer = call_peeruri(active);
		const char *cid = call_id(active);
		err |= odict_entry_add(od, CTRL_COMEBACK_PHONE_KEY_CALL_STATE,
				       ODICT_STRING, st ? st : "UNKNOWN");
		err |= odict_entry_add(od, CTRL_COMEBACK_PHONE_KEY_CALL_INCOMING,
				       ODICT_BOOL,
				       call_state(active) == CALL_STATE_INCOMING);
		err |= odict_entry_add(od, CTRL_COMEBACK_PHONE_KEY_ON_HOLD, ODICT_BOOL,
				       call_is_onhold(active));
		if (peer)
			err |= odict_entry_add(od, CTRL_COMEBACK_PHONE_KEY_PEERURI,
					       ODICT_STRING, peer);
		if (cid)
			err |= odict_entry_add(od, CTRL_COMEBACK_PHONE_KEY_CALL_ID,
					       ODICT_STRING, cid);
	}
	if (tok)
		err |= odict_entry_add(od, CTRL_COMEBACK_PHONE_KEY_TOKEN, ODICT_STRING,
				       tok);
	if (!err)
		err = custom_encode_to_mbuf(resp, od);
	mem_deref(od);
	if (err)
		return err;
	resp->pos = NETSTRING_HEADER_SIZE;
	return ctrl_tcp_auth_send_authenticated(custom->auth, tc, resp);
}

/* ---- public composition API ---- */

int ctrl_tcp_comeback_phone_prepare(struct ctrl_tcp_comeback_phone *custom,
			    const struct mbuf *in, struct mbuf **out)
{
	if (!custom)
		return EINVAL;
	return ctrl_tcp_auth_prepare(custom->auth, in, out);
}

int ctrl_tcp_comeback_phone_send_authenticated(struct ctrl_tcp_comeback_phone *custom,
				       struct tcp_conn *tc, struct mbuf *mb)
{
	if (!custom)
		return EINVAL;
	return ctrl_tcp_auth_send_authenticated(custom->auth, tc, mb);
}

int ctrl_tcp_comeback_phone_handle(struct ctrl_tcp_comeback_phone *custom,
			   struct tcp_conn *tc, const char *cmd,
			   const char *prm, const char *tok,
			   struct mbuf *resp, bool *handled)
{
	struct ctrl_tcp_auth_session session;
	struct ctrl_tcp_auth_session *sessionp = NULL;
	int err;

	if (!custom || !handled)
		return EINVAL;

	err = ctrl_tcp_auth_handle(custom->auth, tc, cmd, prm, tok, resp,
				   handled);
	if (err || *handled)
		return err;

	if (str_cmp(cmd, CTRL_COMEBACK_PHONE_CMD_GET_AUDIO_SESSION) == 0) {
		*handled = true;
		bool aead = ctrl_tcp_auth_get_session(custom->auth,
						      &session) == 0;
		if (aead)
			sessionp = &session;
		err = ctrl_tcp_audio_handle_get_session(custom->audio,
							sessionp, aead, resp,
							tok);
		if (err)
			return err;
		resp->pos = NETSTRING_HEADER_SIZE;
		return ctrl_tcp_auth_send_authenticated(custom->auth, tc,
							resp);
	}

	if (str_cmp(cmd, CTRL_COMEBACK_PHONE_CMD_GET_CALL_STATE) == 0) {
		*handled = true;
		return comeback_phone_get_call_state(custom, tc, resp, tok);
	}

	return 0;
}

bool ctrl_tcp_comeback_phone_accept_allowed(const struct ctrl_tcp_comeback_phone *custom)
{
	return custom && ctrl_tcp_auth_accept_allowed(custom->auth);
}

void ctrl_tcp_comeback_phone_on_accept(struct ctrl_tcp_comeback_phone *custom)
{
	if (custom)
		ctrl_tcp_auth_on_accept(custom->auth);
}

void ctrl_tcp_comeback_phone_on_close(struct ctrl_tcp_comeback_phone *custom)
{
	if (custom)
		ctrl_tcp_auth_on_close(custom->auth);
}

/* ---- lifecycle ---- */

static void custom_destructor(void *arg)
{
	struct ctrl_tcp_comeback_phone *custom = arg;

	ctrl_tcp_audio_reset(custom->audio);
	mem_deref(custom->audio);
	mem_deref(custom->auth);
}

int ctrl_tcp_comeback_phone_alloc(struct ctrl_tcp_comeback_phone **customp,
			  void (*deferred_close)(void *arg), void *arg)
{
	struct ctrl_tcp_comeback_phone *custom;
	struct ctrl_tcp_auth_hooks hooks = {
		.authenticated = comeback_phone_on_authenticated,
		.reset = comeback_phone_on_reset,
		.deferred_close = comeback_phone_on_deferred_close,
	};
	int err;

	if (!customp || !deferred_close)
		return EINVAL;

	custom = mem_zalloc(sizeof(*custom), custom_destructor);
	if (!custom)
		return ENOMEM;
	custom->deferred_close = deferred_close;
	custom->close_arg = arg;

	err = ctrl_tcp_auth_alloc(&custom->auth, &hooks, custom);
	if (err)
		goto out;
	err = ctrl_tcp_audio_alloc(&custom->audio);
	if (err)
		goto out;

	*customp = custom;
	return 0;

 out:
	mem_deref(custom);
	return err;
}

void ctrl_tcp_comeback_phone_free(struct ctrl_tcp_comeback_phone *custom)
{
	mem_deref(custom);
}
