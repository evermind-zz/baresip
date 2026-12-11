/**
 * @file ctrl_tcp_wire.c  Shared JSON encoding helpers for ctrl_tcp
 *
 * All fork-specific ctrl_tcp modules encode their responses through these
 * helpers so the netstring header handling and hex formatting exist once.
 */

#include <stdio.h>
#include <string.h>

#include <re.h>
#include <baresip.h>

#include "tcp_netstring.h"
#include "ctrl_tcp_wire.h"

static int wire_print_handler(const char *p, size_t size, void *arg)
{
	struct mbuf *mb = arg;

	return mbuf_write_mem(mb, (uint8_t *)p, size);
}

int ctrl_tcp_wire_encode_json(struct mbuf *mb, struct odict *od)
{
	struct re_printf pf = {wire_print_handler, mb};

	if (!mb || !od)
		return EINVAL;

	mbuf_reset(mb);
	mb->pos = NETSTRING_HEADER_SIZE;
	return json_encode_odict(&pf, od);
}

void ctrl_tcp_wire_hex(char *out, const uint8_t *in, size_t len)
{
	if (!out || !in)
		return;

	for (size_t i = 0; i < len; i++)
		snprintf(out + i * CTRL_HEX_STEP, CTRL_HEX_CHARS, "%02x", in[i]);
}
