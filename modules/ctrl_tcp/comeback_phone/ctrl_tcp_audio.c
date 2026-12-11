/**
 * @file ctrl_tcp_audio.c  netaudio bridge for ctrl_tcp
 *
 * Fork-specific glue between an authenticated control session and the
 * netaudio module. This file owns the netaudio lookup and port configuration;
 * it does not know passwords, X25519, or AEAD keys beyond the audio session
 * material passed to it.
 */

#include <string.h>
#include <stdio.h>
#include <stdint.h>

#include <re.h>
#include <baresip.h>

#include "crypto_frame.h"
#include "ctrl_tcp_audio.h"
#include "ctrl_tcp_wire.h"
#include "tcp_netstring.h"

#ifndef STATIC
#include <dlfcn.h>
#endif

#define CTRL_AUDIO_CONF_PORT "netaudio_port"
#define CTRL_AUDIO_CONF_TCP_PORT "netaudio_tcp_port"
#define CTRL_AUDIO_ODICT_SIZE 8
#define CTRL_AUDIO_MODULE_PATH_MAX 256

#ifndef STATIC
#define CTRL_AUDIO_MODULE "netaudio.so"
#define CTRL_AUDIO_SET_SYMBOL "netaudio_set_session"
#define CTRL_AUDIO_CLEAR_SYMBOL "netaudio_clear_session"
#define CTRL_AUDIO_TCP_PORT_SYMBOL "netaudio_tcp_port"
typedef int (*ctrl_tcp_audio_set_fn)(const uint8_t *, const uint8_t *,
				     const uint8_t *, uint16_t);
typedef int (*ctrl_tcp_audio_clear_fn)(void);
typedef uint16_t (*ctrl_tcp_audio_tcp_port_fn)(void);
#endif

struct ctrl_tcp_audio {
#ifdef STATIC
	bool warned_missing;
#else
	ctrl_tcp_audio_set_fn set_session;
	ctrl_tcp_audio_clear_fn clear_session;
	ctrl_tcp_audio_tcp_port_fn tcp_port;
	bool resolved;
	bool warned_missing;
#endif
};

/* ---- configuration ---- */

static uint16_t audio_configured_port(const char *name)
{
	uint32_t port = CF_DEFAULT_PORT;

	(void)conf_get_u32(conf_cur(), name, &port);
	if (port == 0 || port > CF_PORT_MAX)
		return (uint16_t)CF_DEFAULT_PORT;
	return (uint16_t)port;
}

/* TCP audio is disabled unless netaudio_tcp_port is configured. */
static uint16_t audio_configured_tcp_port(void)
{
	uint32_t port = 0;

	if (conf_get_u32(conf_cur(), CTRL_AUDIO_CONF_TCP_PORT, &port) != 0)
		return 0;
	if (port == 0 || port > CF_PORT_MAX)
		return 0;
	return (uint16_t)port;
}

/* ---- netaudio lookup ---- */

#ifdef STATIC
extern int netaudio_set_session(const uint8_t *, const uint8_t *,
				const uint8_t *, uint16_t);
extern int netaudio_clear_session(void);
extern uint16_t netaudio_tcp_port(void);
#else
static void audio_resolve(struct ctrl_tcp_audio *audio)
{
	char mod_path[CTRL_AUDIO_MODULE_PATH_MAX] = "";
	struct pl pl_path = PL_INIT;
	void *h;

	if (audio->resolved)
		return;
	audio->resolved = true;

	if (conf_get(conf_cur(), "module_path", &pl_path) == 0)
		re_snprintf(mod_path, sizeof(mod_path), "%r/%s", &pl_path,
			    CTRL_AUDIO_MODULE);
	else
		re_snprintf(mod_path, sizeof(mod_path), "%s",
			    CTRL_AUDIO_MODULE);
	h = dlopen(mod_path, RTLD_NOW | RTLD_LOCAL);
	if (!h)
		h = dlopen(CTRL_AUDIO_MODULE, RTLD_NOW | RTLD_LOCAL);
	if (h) {
		void *sym = dlsym(h, CTRL_AUDIO_SET_SYMBOL);
		if (sym)
			memcpy(&audio->set_session, &sym,
			       sizeof(audio->set_session));
		sym = dlsym(h, CTRL_AUDIO_CLEAR_SYMBOL);
		if (sym)
			memcpy(&audio->clear_session, &sym,
			       sizeof(audio->clear_session));
		sym = dlsym(h, CTRL_AUDIO_TCP_PORT_SYMBOL);
		if (sym)
			memcpy(&audio->tcp_port, &sym,
			       sizeof(audio->tcp_port));
		/* Keep the handle open for the process lifetime. */
	}
	if (!audio->set_session && !audio->warned_missing) {
		warning("ctrl_tcp: netaudio module not available,"
			" audio disabled\n");
		audio->warned_missing = true;
	}
}
#endif

static void audio_install_keys(struct ctrl_tcp_audio *audio,
			       const uint8_t sid[CF_SESSION_ID_LEN],
			       const uint8_t tx[CF_KEY_LEN],
			       const uint8_t rx[CF_KEY_LEN], uint16_t port)
{
	int err = 0;
#ifdef STATIC
	(void)audio;
	err = netaudio_set_session(sid, tx, rx, port);
#else
	audio_resolve(audio);
	if (audio->set_session)
		err = audio->set_session(sid, tx, rx, port);
#endif
	if (err)
		warning("ctrl_tcp: netaudio_set_session failed (%d)\n", err);
}

/* Prefer the port netaudio actually listens on; a configured-but-failed TCP
 * listener must not be advertised to the dialer. */
static uint16_t audio_tcp_port(struct ctrl_tcp_audio *audio)
{
#ifdef STATIC
	(void)audio;
	return netaudio_tcp_port();
#else
	audio_resolve(audio);
	if (audio->tcp_port)
		return audio->tcp_port();
	return audio_configured_tcp_port();
#endif
}

void ctrl_tcp_audio_install(struct ctrl_tcp_audio *audio,
			    const struct ctrl_tcp_auth_session *session)
{
	uint16_t port;

	if (!audio || !session)
		return;
	port = audio_configured_port(CTRL_AUDIO_CONF_PORT);
	audio_install_keys(audio, session->session_id, session->audio_tx,
			   session->audio_rx, port);
}

void ctrl_tcp_audio_reset(struct ctrl_tcp_audio *audio)
{
#ifdef STATIC
	(void)audio;
	(void)netaudio_clear_session();
#else
	if (!audio)
		return;
	audio_resolve(audio);
	if (audio->clear_session)
		audio->clear_session();
	else if (audio->set_session) {
		/* Older netaudio without a clear operation: install an empty,
		 * invalid session rather than leaving the old keys active. */
		uint8_t zero_sid[CF_SESSION_ID_LEN] = {0};
		uint8_t zero_key[CF_KEY_LEN] = {0};
		uint16_t port = audio_configured_port(CTRL_AUDIO_CONF_PORT);
		audio->set_session(zero_sid, zero_key, zero_key, port);
	}
#endif
}

/* ---- get_audio_session ---- */

int ctrl_tcp_audio_handle_get_session(
	struct ctrl_tcp_audio *audio,
	const struct ctrl_tcp_auth_session *session, bool aead,
	struct mbuf *resp, const char *tok)
{
	uint16_t port = audio_configured_port(CTRL_AUDIO_CONF_PORT);
	uint16_t tcp_port;
	uint8_t sid[CF_SESSION_ID_LEN];
	char sidh[CTRL_HEX_BUF_LEN(CF_SESSION_ID_LEN)] = "";
	char txh[CTRL_HEX_BUF_LEN(CF_KEY_LEN)] = "";
	char rxh[CTRL_HEX_BUF_LEN(CF_KEY_LEN)] = "";
	struct odict *od = NULL;
	int err;

	if (!audio)
		return EINVAL;

	tcp_port = audio_tcp_port(audio);

	if (session) {
		memcpy(sid, session->session_id, sizeof(sid));
	} else if (aead) {
		return EINVAL;
	} else {
		uint8_t tx[CF_KEY_LEN], rx[CF_KEY_LEN];
		randombytes_buf(sid, sizeof(sid));
		randombytes_buf(tx, sizeof(tx));
		randombytes_buf(rx, sizeof(rx));
		audio_install_keys(audio, sid, tx, rx, port);
		ctrl_tcp_wire_hex(txh, tx, sizeof(tx));
		ctrl_tcp_wire_hex(rxh, rx, sizeof(rx));
		sodium_memzero(tx, sizeof(tx));
		sodium_memzero(rx, sizeof(rx));
	}
	ctrl_tcp_wire_hex(sidh, sid, sizeof(sid));

	err = odict_alloc(&od, CTRL_AUDIO_ODICT_SIZE);
	if (err)
		return err;
	err |= odict_entry_add(od, CTRL_KEY_RESPONSE, ODICT_BOOL, true);
	err |= odict_entry_add(od, CTRL_KEY_OK, ODICT_BOOL, true);
	err |= odict_entry_add(od, CTRL_KEY_SESSION_ID, ODICT_STRING,
			       sidh);
	if (!aead) {
		/* Client tx is server rx; client rx is server tx. */
		err |= odict_entry_add(od, CTRL_KEY_SESSION_KEY_TX,
				       ODICT_STRING, rxh);
		err |= odict_entry_add(od, CTRL_KEY_SESSION_KEY_RX,
				       ODICT_STRING, txh);
	}
	err |= odict_entry_add(od, CTRL_KEY_UDP_PORT, ODICT_INT,
			       (int64_t)port);
	err |= odict_entry_add(od, CTRL_KEY_TCP_PORT, ODICT_INT,
			       (int64_t)tcp_port);
	if (tok)
		err |= odict_entry_add(od, CTRL_KEY_TOKEN, ODICT_STRING,
				       tok);
	if (!err)
		err = ctrl_tcp_wire_encode_json(resp, od);
	mem_deref(od);
	return err;
}

/* ---- lifecycle ---- */

static void audio_destructor(void *arg)
{
	(void)arg;
}

int ctrl_tcp_audio_alloc(struct ctrl_tcp_audio **audiop)
{
	struct ctrl_tcp_audio *audio;

	if (!audiop)
		return EINVAL;
	audio = mem_zalloc(sizeof(*audio), audio_destructor);
	if (!audio)
		return ENOMEM;
	*audiop = audio;
	return 0;
}

void ctrl_tcp_audio_free(struct ctrl_tcp_audio *audio)
{
	mem_deref(audio);
}
