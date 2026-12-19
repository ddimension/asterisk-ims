/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 André Valentin <avalentin@marcant.net> */
/* The card API's dispatch and helpers (card.h). */
#include <string.h>

#include "card.h"

static const struct {
	int err;
	const char *name;
} names[] = {
	{ CARD_OK, "ok" },
	{ CARD_SYNC, "sync" },
	{ CARD_E_MAC, "mac" },
	{ CARD_E_NO_MODEM, "no_modem" },
	{ CARD_E_NO_CARD, "no_card" },
	{ CARD_E_CARD_LENT, "card_lent" },
	{ CARD_E_SIM_TRANSPORT, "sim_transport" },
	{ CARD_E_NOT_ALLOWED, "not_allowed" },
	{ CARD_E_BUSY, "busy" },
	{ CARD_E_RATE_LIMITED, "rate_limited" },
	{ CARD_E_INVALID, "invalid_challenge" },
	{ CARD_E_NO_SUCH_MODEM, "no_such_modem" },
	{ CARD_E_AUTH, "auth" },
	{ CARD_E_TRANSPORT, "transport" },
	{ CARD_E_PROTOCOL, "protocol" },
	{ CARD_E_CONFIG, "config" },
};

const char *card_strerror(int err)
{
	for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++)
		if (names[i].err == err)
			return names[i].name;
	return "unknown";
}

int card_err_from_name(const char *name)
{
	if (!name)
		return CARD_E_PROTOCOL;
	for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++)
		if (!strcmp(names[i].name, name))
			return names[i].err;
	return CARD_E_PROTOCOL;
}

struct card *card_open(const struct card_conf *conf, int *err)
{
	*err = CARD_E_CONFIG;
	if (!conf || !conf->uri)
		return NULL;
	if (!strncmp(conf->uri, "wwand:", 6))
		return card_wwand_open(conf, conf->uri + 6, err);
	if (!strncmp(conf->uri, "rsim:", 5))
		return card_rsim_open(conf, conf->uri + 5, err);
	return NULL;
}

int card_identity(struct card *c, struct card_identity *id)
{
	memset(id, 0, sizeof(*id));
	c->detail[0] = 0;
	return c->ops->identity(c, id);
}

int card_aka(struct card *c, const uint8_t rand[CARD_RAND_LEN],
	const uint8_t autn[CARD_AUTN_LEN], struct card_aka *out, unsigned *retry_ms)
{
	memset(out, 0, sizeof(*out));
	*retry_ms = 0;
	c->detail[0] = 0;
	return c->ops->aka(c, rand, autn, out, retry_ms);
}

void card_aka_wipe(struct card_aka *out)
{
	explicit_bzero(out, sizeof(*out));
}

void card_close(struct card *c)
{
	if (c)
		c->ops->close(c);
}

const char *card_detail(const struct card *c)
{
	return c->detail;
}

static int nibble(char ch)
{
	if (ch >= '0' && ch <= '9')
		return ch - '0';
	if (ch >= 'a' && ch <= 'f')
		return ch - 'a' + 10;
	if (ch >= 'A' && ch <= 'F')
		return ch - 'A' + 10;
	return -1;
}

int card_hex_decode(const char *hex, uint8_t *out, size_t len)
{
	if (!hex || strlen(hex) != 2 * len)
		return -1;
	for (size_t i = 0; i < len; i++) {
		int hi = nibble(hex[2 * i]), lo = nibble(hex[2 * i + 1]);

		if (hi < 0 || lo < 0)
			return -1;
		out[i] = (uint8_t)(hi << 4 | lo);
	}
	return 0;
}

void card_hex_encode(const uint8_t *in, size_t len, char *out)
{
	static const char d[] = "0123456789abcdef";

	for (size_t i = 0; i < len; i++) {
		out[2 * i] = d[in[i] >> 4];
		out[2 * i + 1] = d[in[i] & 15];
	}
	out[2 * len] = 0;
}
