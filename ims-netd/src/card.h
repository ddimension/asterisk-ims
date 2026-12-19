/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 André Valentin <avalentin@marcant.net> */
/*
 * The card API: a line's USIM, wherever it sits. Two calls, plain AKA only
 * (EAP-AKA towards an untrusted ePDG and IMS-AKA in REGISTER, TS 33.402
 * 8.2; no AKA'):
 *
 *   card_identity()  IMSI, ICCID, the MNC length (EF_AD), the IMEI if any
 *   card_aka()       RES/CK/IK for RAND/AUTN, or AUTS on a sequence error
 *
 * Backends, chosen by the URI of the line's `card` setting:
 *
 *   wwand:<https URL of /ubus>#modem=<name>   a router's wwand.simauth
 *   rsim:<spec>                               a reader of this host, through
 *                                             wwand-rsim's rsim-card <spec>
 *
 * Calls block; they take well under a second (an AKA over HTTPS on the
 * Chateau's E392 answered in 0.07 s), at most about 10 s when the router
 * does not answer. No key material is ever logged. Wiping is best effort:
 * our buffers are wiped, the copies in libcurl's, OpenSSL's and json-c's
 * buffers are not (ims-netd turns core dumps off for that reason).
 */
#ifndef IMS_CARD_H
#define IMS_CARD_H

#include <stddef.h>
#include <stdint.h>

#define CARD_RAND_LEN 16
#define CARD_AUTN_LEN 16
#define CARD_RES_MAX 16
#define CARD_CK_LEN 16
#define CARD_IK_LEN 16
#define CARD_AUTS_LEN 14

/* results: 0 ok, CARD_SYNC = AUTS instead of RES, otherwise one of these
 * (negative); card_strerror() gives the wire name */
enum card_err {
	CARD_OK = 0,
	CARD_SYNC = 1,
	CARD_E_MAC = -1,            /* the card refused AUTN */
	CARD_E_NO_MODEM = -2,
	CARD_E_NO_CARD = -3,
	CARD_E_CARD_LENT = -4,      /* lent to another modem (rsim) */
	CARD_E_SIM_TRANSPORT = -5,  /* the card answered nothing usable */
	CARD_E_NOT_ALLOWED = -6,    /* the router does not grant this modem */
	CARD_E_BUSY = -7,           /* retry after retry_ms */
	CARD_E_RATE_LIMITED = -8,   /* retry after retry_ms */
	CARD_E_INVALID = -9,        /* the request was malformed */
	CARD_E_NO_SUCH_MODEM = -10,
	CARD_E_AUTH = -11,          /* our login was refused */
	CARD_E_TRANSPORT = -12,     /* the router could not be reached */
	CARD_E_PROTOCOL = -13,      /* an answer we do not understand */
	CARD_E_CONFIG = -14,
};

struct card_identity {
	char imsi[16];
	char iccid[21];
	int mnc_digits;             /* 2 or 3, 0 = unknown (EF_AD unreadable) */
	char imei[17];              /* "" without one */
	uint64_t generation;        /* grows on every card change */
};

struct card_aka {
	uint8_t res[CARD_RES_MAX];
	size_t res_len;
	uint8_t ck[CARD_CK_LEN];
	uint8_t ik[CARD_IK_LEN];
	uint8_t auts[CARD_AUTS_LEN];  /* only with CARD_SYNC */
	uint64_t generation;        /* the card's, 0 when the backend has none */
};

/* what a backend needs; strings stay owned by the caller */
struct card_conf {
	const char *uri;            /* the `card` setting */
	const char *username;       /* wwand: the rpcd login */
	const char *password;       /* wwand: its password (wiped by the caller) */
	const char *tls_sha256;     /* wwand: the pinned certificate, AA:BB:.. */
	unsigned session_timeout;   /* wwand: rpcd session lifetime, seconds */
	const char *rsim_card;      /* rsim: the helper, "" = rsim-card from PATH */
};

struct card;

struct card_ops {
	int (*identity)(struct card *c, struct card_identity *id);
	int (*aka)(struct card *c, const uint8_t rand[CARD_RAND_LEN],
		const uint8_t autn[CARD_AUTN_LEN], struct card_aka *out, unsigned *retry_ms);
	void (*close)(struct card *c);
};

struct card {
	const struct card_ops *ops;
	char detail[160];           /* the last error in words, no secrets */
};

/* open the backend the URI names; NULL with *err set on failure */
struct card *card_open(const struct card_conf *conf, int *err);
int card_identity(struct card *c, struct card_identity *id);
/* out is wiped by card_aka_wipe(); retry_ms set with BUSY/RATE_LIMITED */
int card_aka(struct card *c, const uint8_t rand[CARD_RAND_LEN],
	const uint8_t autn[CARD_AUTN_LEN], struct card_aka *out, unsigned *retry_ms);
void card_aka_wipe(struct card_aka *out);
void card_close(struct card *c);
const char *card_detail(const struct card *c);

const char *card_strerror(int err);
/* the wire name back to the code (wwand.simauth's `error`) */
int card_err_from_name(const char *name);

/* hex helpers: 0 / -1 */
int card_hex_decode(const char *hex, uint8_t *out, size_t len);
void card_hex_encode(const uint8_t *in, size_t len, char *out);

/* backends */
struct card *card_wwand_open(const struct card_conf *conf, const char *rest, int *err);
struct card *card_rsim_open(const struct card_conf *conf, const char *rest, int *err);

#endif
