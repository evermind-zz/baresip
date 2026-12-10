/**
 * @file ctrl_tcp_audio.h  netaudio bridge for ctrl_tcp
 *
 * This layer owns the netaudio module lookup, its port configuration and
 * get_audio_session. It does not know passwords or AEAD state; the caller
 * supplies the already-derived session material.
 */

#ifndef CTRL_TCP_AUDIO_H
#define CTRL_TCP_AUDIO_H

#include <stdbool.h>

#include <re.h>
#include "ctrl_tcp_auth.h"

struct ctrl_tcp_audio;

int ctrl_tcp_audio_alloc(struct ctrl_tcp_audio **audiop);
void ctrl_tcp_audio_free(struct ctrl_tcp_audio *audio);

/** Install authenticated audio keys into netaudio. */
void ctrl_tcp_audio_install(struct ctrl_tcp_audio *audio,
			    const struct ctrl_tcp_auth_session *session);

/** Clear any installed netaudio session. */
void ctrl_tcp_audio_reset(struct ctrl_tcp_audio *audio);

/**
 * Handle get_audio_session and encode the response into @p resp.
 *
 * @param session  Authenticated AEAD session material, or NULL in legacy
 *                 mode. Legacy keys are generated and installed here.
 * @param aead     Whether the response must omit clear-text session keys.
 *
 * The caller sets the netstring position and sends @p resp.
 */
int ctrl_tcp_audio_handle_get_session(
	struct ctrl_tcp_audio *audio,
	const struct ctrl_tcp_auth_session *session, bool aead,
	struct mbuf *resp, const char *tok);

#endif /* CTRL_TCP_AUDIO_H */
