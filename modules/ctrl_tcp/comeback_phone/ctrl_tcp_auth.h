/**
 * @file ctrl_tcp_auth.h  Authentication and AEAD layer for ctrl_tcp
 *
 * This layer owns passwords, X25519 bootstrap, AEAD framing, authentication
 * timing and the derived session keys. It deliberately knows nothing about
 * netaudio or about ctrl_tcp's own data structures.
 */

#ifndef CTRL_TCP_AUTH_H
#define CTRL_TCP_AUTH_H

#include <stdbool.h>
#include <stdint.h>

#include <re.h>
#include "crypto_frame.h"

struct mbuf;
struct tcp_conn;

/** Session material that other fork layers may need after authentication. */
struct ctrl_tcp_auth_session {
	uint8_t session_id[CF_SESSION_ID_LEN];
	uint8_t audio_tx[CF_KEY_LEN];  /* server -> client */
	uint8_t audio_rx[CF_KEY_LEN];  /* client -> server */
};

struct ctrl_tcp_auth_hooks {
	void (*authenticated)(void *arg,
			      const struct ctrl_tcp_auth_session *session);
	void (*reset)(void *arg);
	void (*deferred_close)(void *arg);
};

struct ctrl_tcp_auth;

int ctrl_tcp_auth_alloc(struct ctrl_tcp_auth **authp,
			const struct ctrl_tcp_auth_hooks *hooks, void *arg);
void ctrl_tcp_auth_free(struct ctrl_tcp_auth *auth);

/** Copy the derived audio session material, if a session is ready. */
int ctrl_tcp_auth_get_session(const struct ctrl_tcp_auth *auth,
			      struct ctrl_tcp_auth_session *session);

/** Reset per-connection auth/AEAD state and notify the reset hook. */
void ctrl_tcp_auth_reset(struct ctrl_tcp_auth *auth);

/** Start the authentication deadline for a new connection. */
void ctrl_tcp_auth_on_accept(struct ctrl_tcp_auth *auth);

/** Cancel the auth timer and reset auth/AEAD state. */
void ctrl_tcp_auth_on_close(struct ctrl_tcp_auth *auth);

/** Whether new connections are currently allowed by the backoff guard. */
bool ctrl_tcp_auth_accept_allowed(const struct ctrl_tcp_auth *auth);

/**
 * Prepare one incoming netstring payload for JSON parsing.
 *
 * When encryption is active, *@p out receives a newly allocated plaintext
 * mbuf that the caller owns. Otherwise *@p out is set to NULL and the input
 * mbuf should be used unchanged.
 */
int ctrl_tcp_auth_prepare(struct ctrl_tcp_auth *auth,
			  const struct mbuf *in, struct mbuf **out);

/**
 * Send an mbuf only for an authenticated connection.
 *
 * @return 0 if sent or deliberately not sent, otherwise send error.
 */
int ctrl_tcp_auth_send_authenticated(struct ctrl_tcp_auth *auth,
				     struct tcp_conn *tc, struct mbuf *mb);

/**
 * Handle kx_hello/auth and the unauthenticated-command gate.
 *
 * When auth handles a command, *@p handled is set to true and the response
 * has already been sent. When it returns false, the command is an ordinary
 * authenticated command for the caller/composition layer.
 */
int ctrl_tcp_auth_handle(struct ctrl_tcp_auth *auth, struct tcp_conn *tc,
			 const char *cmd, const char *prm, const char *tok,
			 struct mbuf *resp, bool *handled);

#endif /* CTRL_TCP_AUTH_H */
