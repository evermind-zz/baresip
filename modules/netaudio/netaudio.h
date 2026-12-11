/* internal header for netaudio module */
#ifndef NETAUDIO_MOD_H
#define NETAUDIO_MOD_H

#include <stdint.h>
#include <stdbool.h>
#include <re.h>
#include <baresip.h>

int netaudio_session_generate(void);
int netaudio_session_get(uint8_t *session_id, uint8_t *tx_key, uint8_t *rx_key);
int netaudio_set_session(const uint8_t *session_id, const uint8_t *tx_key,
                         const uint8_t *rx_key, uint16_t port);
int netaudio_clear_session(void);
uint16_t netaudio_port(void);
uint16_t netaudio_tcp_port(void);

#endif
