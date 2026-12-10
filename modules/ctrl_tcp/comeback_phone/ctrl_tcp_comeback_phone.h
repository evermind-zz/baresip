/**
 * @file ctrl_tcp_comeback_phone.h  Composition layer for fork-specific ctrl_tcp
 *
 * Owns the auth and audio contexts, routes fork-specific commands, and
 * exposes the small hook surface used by the upstream ctrl_tcp.c.
 */

#ifndef CTRL_TCP_COMEBACK_PHONE_H
#define CTRL_TCP_COMEBACK_PHONE_H

#include <stdbool.h>

#include <re.h>

struct ctrl_tcp_comeback_phone;

int ctrl_tcp_comeback_phone_alloc(struct ctrl_tcp_comeback_phone **customp,
			  void (*deferred_close)(void *arg), void *arg);
void ctrl_tcp_comeback_phone_free(struct ctrl_tcp_comeback_phone *custom);

void ctrl_tcp_comeback_phone_on_accept(struct ctrl_tcp_comeback_phone *custom);
void ctrl_tcp_comeback_phone_on_close(struct ctrl_tcp_comeback_phone *custom);
bool ctrl_tcp_comeback_phone_accept_allowed(const struct ctrl_tcp_comeback_phone *custom);

/**
 * Prepare an incoming payload for JSON parsing. See ctrl_tcp_auth_prepare().
 */
int ctrl_tcp_comeback_phone_prepare(struct ctrl_tcp_comeback_phone *custom,
			    const struct mbuf *in, struct mbuf **out);

/**
 * Handle fork-specific commands. Sets *@p handled when a response was
 * encoded and sent through the auth layer.
 */
int ctrl_tcp_comeback_phone_handle(struct ctrl_tcp_comeback_phone *custom,
			   struct tcp_conn *tc, const char *cmd,
			   const char *prm, const char *tok,
			   struct mbuf *resp, bool *handled);

/** Send only when the underlying auth connection is authenticated. */
int ctrl_tcp_comeback_phone_send_authenticated(struct ctrl_tcp_comeback_phone *custom,
				       struct tcp_conn *tc, struct mbuf *mb);

#endif /* CTRL_TCP_COMEBACK_PHONE_H */
