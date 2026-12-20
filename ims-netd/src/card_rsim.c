// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 André Valentin <avalentin@marcant.net>
/*
 * The rsim: backend (card.h): a card in a reader of this host, through
 * wwand-rsim's rsim-card helper as a child process (its README: one JSON
 * object per line, power_up / tpdu / status / power_down, events
 * "removed" and "inserted" between requests). The line owns the card.
 *
 * The USIM on top is ours (TS 31.102, TS 102 221): power up, the USIM's AID
 * from EF_DIR, EF_ICCID, EF_IMSI and EF_AD, AUTHENTICATE in the 3G context.
 * rsim-card passes TPDUs as they are, so T=0's 61xx (GET RESPONSE) and 6Cxx
 * (the same command again with that Le) are done here.
 *
 * A card with its PIN enabled cannot be read: EF_IMSI answers 6982, which
 * is reported, no PIN is ever sent. No key material is logged.
 */
#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/wait.h>

#include <json-c/json.h>

#include "card.h"

/* one answer of rsim-card: ims-netd serves one request at a time, and
 * card.h promises about 10 s; a reader slower than that (an rspro bank at
 * its 25 s limit) counts as gone and the helper is started anew */
#define RSIM_TIMEOUT_MS 10000
#define APDU_MAX 261

struct card_rsim {
	struct card c;              /* first: card_* cast back */
	char bin[256];
	char spec[256];
	pid_t pid;
	int to, from;               /* the helper's stdin, its stdout */
	char buf[8192];
	size_t len;
	int powered;                /* and the USIM selected once */
	uint8_t aid[16];
	size_t aid_len;
	uint64_t generation;
};

static void detail(struct card_rsim *r, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

static void detail(struct card_rsim *r, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(r->c.detail, sizeof(r->c.detail), fmt, ap);
	va_end(ap);
}

/* --- the helper process ------------------------------------------------ */

static void helper_stop(struct card_rsim *r)
{
	int st;

	if (r->to >= 0)
		close(r->to);          /* EOF: rsim-card powers the card down */
	if (r->from >= 0)
		close(r->from);
	r->to = r->from = -1;
	r->len = 0;
	if (r->pid > 0) {
		/* EOF first (it powers the card down), then TERM, then KILL: at
		 * most about 1.5 s */
		int i;

		for (i = 0; i < 10 && waitpid(r->pid, &st, WNOHANG) == 0; i++)
			usleep(100 * 1000);
		if (i == 10) {
			kill(r->pid, SIGTERM);
			for (i = 0; i < 5 && waitpid(r->pid, &st, WNOHANG) == 0; i++)
				usleep(100 * 1000);
			if (i == 5) {
				kill(r->pid, SIGKILL);
				waitpid(r->pid, &st, 0);
			}
		}
	}
	r->pid = -1;
	if (r->powered)
		r->generation++;
	r->powered = 0;
}

static int helper_start(struct card_rsim *r)
{
	int in[2], out[2];
	pid_t pid;

	if (pipe2(in, O_CLOEXEC) < 0)
		return -1;
	if (pipe2(out, O_CLOEXEC) < 0) {
		close(in[0]);
		close(in[1]);
		return -1;
	}
	pid = fork();
	if (pid < 0) {
		close(in[0]); close(in[1]); close(out[0]); close(out[1]);
		return -1;
	}
	if (!pid) {
		/* stderr stays ours: the helper's log goes to the journal */
		dup2(in[0], 0);
		dup2(out[1], 1);
		signal(SIGPIPE, SIG_DFL);
		/* the reader's helper needs none of our capabilities (ambient
		 * ones would pass to it) */
		prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
		execlp(r->bin, r->bin, r->spec, (char *)NULL);
		_exit(127);
	}
	close(in[0]);
	close(out[1]);
	r->pid = pid;
	r->to = in[1];
	r->from = out[0];
	r->len = 0;
	return 0;
}

/* one line from the helper within the deadline; NULL on EOF or timeout */
static char *read_line(struct card_rsim *r, long deadline_ms)
{
	for (;;) {
		char *nl = memchr(r->buf, '\n', r->len);
		struct timespec now;
		struct pollfd p = { .fd = r->from, .events = POLLIN };
		long left;
		ssize_t n;

		if (nl) {
			static char line[sizeof(r->buf)];
			size_t l = (size_t)(nl - r->buf);

			size_t old = r->len;

			memcpy(line, r->buf, l);
			line[l] = 0;
			memmove(r->buf, nl + 1, r->len - l - 1);
			r->len -= l + 1;
			/* the answer may hold RES/CK/IK: no copy stays behind */
			explicit_bzero(r->buf + r->len, old - r->len);
			return line;
		}
		if (r->len == sizeof(r->buf))
			return NULL;   /* a line that long is no answer of rsim-card */
		clock_gettime(CLOCK_MONOTONIC, &now);
		left = deadline_ms - (now.tv_sec * 1000 + now.tv_nsec / 1000000);
		if (left <= 0)
			return NULL;
		if (poll(&p, 1, (int)left) <= 0)
			continue;
		n = read(r->from, r->buf + r->len, sizeof(r->buf) - r->len);
		if (n <= 0)
			return NULL;
		r->len += (size_t)n;
	}
}

static long now_ms(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* the events that came between requests: a removal or insertion is a card
 * change (generation), the USIM is selected again */
static void event(struct card_rsim *r, const char *ev)
{
	if (!strcmp(ev, "removed") || !strcmp(ev, "inserted")) {
		r->generation++;
		r->powered = 0;
	}
}

/* send one request, the answer object back (put by the caller); NULL with
 * the error in detail */
static struct json_object *request(struct card_rsim *r, const char *req, int *err)
{
	long deadline = now_ms() + RSIM_TIMEOUT_MS;
	size_t n = strlen(req);

	if (r->pid <= 0 && helper_start(r) < 0) {
		detail(r, "rsim-card cannot be started: %s", strerror(errno));
		*err = CARD_E_TRANSPORT;
		return NULL;
	}
	if (write(r->to, req, n) != (ssize_t)n || write(r->to, "\n", 1) != 1) {
		detail(r, "rsim-card is gone");
		helper_stop(r);
		*err = CARD_E_TRANSPORT;
		return NULL;
	}
	for (;;) {
		char *line = read_line(r, deadline);
		struct json_object *o, *x;

		if (!line) {
			detail(r, "rsim-card did not answer");
			helper_stop(r);
			*err = CARD_E_TRANSPORT;
			return NULL;
		}
		o = json_tokener_parse(line);
		explicit_bzero(line, strlen(line));
		if (!o || !json_object_is_type(o, json_type_object)) {
			json_object_put(o);
			detail(r, "rsim-card: an answer that is no JSON object");
			helper_stop(r);
			*err = CARD_E_PROTOCOL;
			return NULL;
		}
		if (json_object_object_get_ex(o, "event", &x)) {
			event(r, json_object_get_string(x));
			json_object_put(o);
			continue;
		}
		if (!json_object_object_get_ex(o, "ok", &x) || !json_object_get_boolean(x)) {
			const char *e = json_object_object_get_ex(o, "error", &x) ? json_object_get_string(x) : "?";

			detail(r, "rsim-card: %s", e);
			*err = !strcmp(e, "no_card") ? CARD_E_NO_CARD
			     : !strcmp(e, "not_powered") || !strcmp(e, "timeout") || !strcmp(e, "io")
			       ? CARD_E_SIM_TRANSPORT : CARD_E_PROTOCOL;
			if (*err == CARD_E_NO_CARD || *err == CARD_E_SIM_TRANSPORT)
				r->powered = 0;
			json_object_put(o);
			return NULL;
		}
		return o;
	}
}

/* --- APDUs (T=0 as rsim-card passes it) ---------------------------------- */

static int tpdu_once(struct card_rsim *r, const uint8_t *cmd, size_t n, uint8_t *resp, size_t *rlen,
                     uint16_t *sw)
{
	char req[2 * APDU_MAX + 64], hex[2 * APDU_MAX + 1];
	struct json_object *o, *d;
	const char *h;
	size_t hl;
	int err = 0;

	card_hex_encode(cmd, n, hex);
	snprintf(req, sizeof(req), "{\"op\":\"tpdu\",\"data\":\"%s\"}", hex);
	o = request(r, req, &err);
	explicit_bzero(req, sizeof(req));
	explicit_bzero(hex, sizeof(hex));
	if (!o)
		return err;
	if (!json_object_object_get_ex(o, "data", &d) || !(h = json_object_get_string(d))
	    || (hl = strlen(h)) < 4 || hl % 2 || hl / 2 - 2 > *rlen || hl >= sizeof(hex)) {
		json_object_put(o);
		detail(r, "rsim-card: a tpdu answer without data");
		return CARD_E_PROTOCOL;
	}
	{
		uint8_t s[2];

		/* data, then SW1 SW2 */
		memcpy(hex, h, hl - 4);
		hex[hl - 4] = 0;
		if (card_hex_decode(hex, resp, hl / 2 - 2) || card_hex_decode(h + hl - 4, s, 2)) {
			explicit_bzero(hex, sizeof(hex));
			json_object_put(o);
			detail(r, "rsim-card: a tpdu answer that is no hex");
			return CARD_E_PROTOCOL;
		}
		explicit_bzero(hex, sizeof(hex));
		*sw = (uint16_t)(s[0] << 8 | s[1]);
	}
	*rlen = hl / 2 - 2;
	explicit_bzero((char *)h, hl);
	json_object_put(o);
	return 0;
}

/* a command with T=0's 61xx and 6Cxx done; resp gets the data */
static int apdu(struct card_rsim *r, const uint8_t *cmd, size_t n, uint8_t *resp, size_t *rlen,
                uint16_t *sw)
{
	uint8_t c[APDU_MAX];
	size_t cap = *rlen, got;
	int rc;

	if (n > sizeof(c))
		return CARD_E_INVALID;
	memcpy(c, cmd, n);
	for (int tries = 0; tries < 4; tries++) {
		got = cap;
		rc = tpdu_once(r, c, n, resp, &got, sw);
		if (rc)
			goto out;
		if ((*sw >> 8) == 0x6c && n == 5) {
			c[4] = (uint8_t)*sw;  /* the right Le: once more */
			continue;
		}
		if ((*sw >> 8) == 0x61) {
			uint8_t g[5] = { 0x00, 0xc0, 0x00, 0x00, (uint8_t)*sw };

			got = cap;
			rc = tpdu_once(r, g, 5, resp, &got, sw);
			if (rc)
				goto out;
		}
		*rlen = got;
		rc = 0;
		goto out;
	}
	rc = CARD_E_SIM_TRANSPORT;
out:
	explicit_bzero(c, sizeof(c));
	return rc;
}

static int sw_ok(uint16_t sw)
{
	return sw == 0x9000 || (sw >> 8) == 0x91;
}

/* SELECT by file id under the current DF (P2 0C: no FCP), or by AID */
static int select_fid(struct card_rsim *r, uint16_t fid, uint16_t *sw)
{
	uint8_t c[7] = { 0x00, 0xa4, 0x00, 0x0c, 0x02, (uint8_t)(fid >> 8), (uint8_t)fid };
	uint8_t resp[256];
	size_t rl = sizeof(resp);
	int rc = apdu(r, c, sizeof(c), resp, &rl, sw);

	/* a card that wants to answer with an FCP: P2 04 */
	if (!rc && (*sw == 0x6a86 || *sw == 0x6b00)) {
		c[3] = 0x04;
		rl = sizeof(resp);
		rc = apdu(r, c, sizeof(c), resp, &rl, sw);
	}
	return rc;
}

static int select_aid(struct card_rsim *r, const uint8_t *aid, size_t n, uint16_t *sw)
{
	uint8_t c[5 + 16], resp[256];
	size_t rl = sizeof(resp);
	int rc;

	c[0] = 0x00; c[1] = 0xa4; c[2] = 0x04; c[3] = 0x04; c[4] = (uint8_t)n;
	memcpy(c + 5, aid, n);
	rc = apdu(r, c, 5 + n, resp, &rl, sw);
	return rc;
}

static int read_binary(struct card_rsim *r, uint8_t *out, size_t want, size_t *got, uint16_t *sw)
{
	uint8_t c[5] = { 0x00, 0xb0, 0x00, 0x00, (uint8_t)want };

	*got = want;
	return apdu(r, c, 5, out, got, sw);
}

/* the card up and the USIM selected; its AID from EF_DIR the first time */
static int usim_ready(struct card_rsim *r)
{
	static const uint8_t usim_rid[7] = { 0xa0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02 };
	struct json_object *o;
	uint16_t sw;
	int rc, err = 0;

	if (r->powered) {
		rc = select_aid(r, r->aid, r->aid_len, &sw);
		if (rc)
			return rc;    /* no_card stays no_card */
		if (sw_ok(sw))
			return 0;
		r->powered = 0;       /* the card was reset: up again */
	}
	o = request(r, "{\"op\":\"power_up\"}", &err);
	if (!o)
		return err;
	json_object_put(o);
	r->generation++;

	/* EF_DIR (2F00): the application template with the USIM's AID */
	r->aid_len = 0;
	if (!(rc = select_fid(r, 0x3f00, &sw)) && sw_ok(sw) && !(rc = select_fid(r, 0x2f00, &sw)) && sw_ok(sw)) {
		for (int rec = 1; rec <= 16 && !r->aid_len; rec++) {
			uint8_t c[5] = { 0x00, 0xb2, (uint8_t)rec, 0x04, 0x00 }, d[256];
			size_t dl = sizeof(d);

			if (apdu(r, c, 5, d, &dl, &sw) || !sw_ok(sw))
				break;
			/* 61 L 4F L <AID> ... */
			if (dl > 4 && d[0] == 0x61 && d[2] == 0x4f && d[3] <= 16 && (size_t)d[3] + 4 <= dl
			    && d[3] >= sizeof(usim_rid) && !memcmp(d + 4, usim_rid, sizeof(usim_rid))) {
				memcpy(r->aid, d + 4, d[3]);
				r->aid_len = d[3];
			}
		}
	}
	if (rc)
		return rc;
	if (!r->aid_len) {
		/* no EF_DIR entry: the RID and app code alone, a partial AID */
		memcpy(r->aid, usim_rid, sizeof(usim_rid));
		r->aid_len = sizeof(usim_rid);
	}
	rc = select_aid(r, r->aid, r->aid_len, &sw);
	if (rc)
		return rc;
	if (!sw_ok(sw)) {
		detail(r, "no USIM on the card (SELECT %04X)", sw);
		return CARD_E_NO_CARD;
	}
	r->powered = 1;
	return 0;
}

/* --- the card API -------------------------------------------------------- */

static void bcd_swapped(const uint8_t *in, size_t n, char *out, size_t outlen, int skip_first)
{
	size_t o = 0;

	for (size_t i = 0; i < n; i++) {
		uint8_t d[2] = { (uint8_t)(in[i] & 0x0f), (uint8_t)(in[i] >> 4) };

		for (int k = (i == 0 && skip_first) ? 1 : 0; k < 2; k++) {
			if (d[k] > 9 || o + 1 >= outlen)
				goto done;
			out[o++] = (char)('0' + d[k]);
		}
	}
done:
	out[o] = 0;
}

static int r_identity(struct card *c, struct card_identity *id)
{
	struct card_rsim *r = (struct card_rsim *)c;
	uint8_t d[32];
	size_t dl;
	uint16_t sw;
	int rc;

	rc = usim_ready(r);
	if (rc)
		return rc;
	/* EF_ICCID under the MF */
	if (!(rc = select_fid(r, 0x3f00, &sw)) && sw_ok(sw) && !(rc = select_fid(r, 0x2fe2, &sw))
	    && sw_ok(sw) && !(rc = read_binary(r, d, 10, &dl, &sw)) && sw_ok(sw))
		bcd_swapped(d, dl, id->iccid, sizeof(id->iccid), 0);
	if (rc)
		return rc;
	/* EF_IMSI and EF_AD in the USIM */
	if ((rc = select_aid(r, r->aid, r->aid_len, &sw)) || !sw_ok(sw))
		return rc ? rc : CARD_E_SIM_TRANSPORT;
	if ((rc = select_fid(r, 0x6f07, &sw)))
		return rc;
	if (sw_ok(sw))
		rc = read_binary(r, d, 9, &dl, &sw);
	if (rc)
		return rc;
	if (sw == 0x6982) {
		detail(r, "EF_IMSI needs the PIN: disable the card's PIN (not supported)");
		return CARD_E_NOT_ALLOWED;
	}
	if (!sw_ok(sw) || dl < 2 || d[0] < 1 || d[0] > 8 || (size_t)d[0] + 1 > dl) {
		detail(r, "EF_IMSI unreadable (%04X)", sw);
		return CARD_E_SIM_TRANSPORT;
	}
	bcd_swapped(d + 1, d[0], id->imsi, sizeof(id->imsi), 1);
	if (strlen(id->imsi) < 6) {
		detail(r, "EF_IMSI too short");
		return CARD_E_SIM_TRANSPORT;
	}
	id->mnc_digits = 0;
	if (!select_fid(r, 0x6fad, &sw) && sw_ok(sw) && !read_binary(r, d, 4, &dl, &sw) && sw_ok(sw) && dl >= 4
	    && ((d[3] & 0x0f) == 2 || (d[3] & 0x0f) == 3))
		id->mnc_digits = d[3] & 0x0f;
	id->generation = r->generation;
	return 0;
}

static int r_aka(struct card *c, const uint8_t rand[CARD_RAND_LEN], const uint8_t autn[CARD_AUTN_LEN],
                 struct card_aka *out, unsigned *retry_ms)
{
	struct card_rsim *r = (struct card_rsim *)c;
	uint8_t cmd[5 + 1 + CARD_RAND_LEN + 1 + CARD_AUTN_LEN], d[256];
	size_t dl = sizeof(d);
	uint16_t sw;
	int rc;

	(void)retry_ms;
	rc = usim_ready(r);
	if (rc)
		return rc;
	/* AUTHENTICATE, 3G context (TS 31.102 7.1.2) */
	cmd[0] = 0x00; cmd[1] = 0x88; cmd[2] = 0x00; cmd[3] = 0x81; cmd[4] = 0x22;
	cmd[5] = CARD_RAND_LEN;
	memcpy(cmd + 6, rand, CARD_RAND_LEN);
	cmd[6 + CARD_RAND_LEN] = CARD_AUTN_LEN;
	memcpy(cmd + 7 + CARD_RAND_LEN, autn, CARD_AUTN_LEN);
	rc = apdu(r, cmd, sizeof(cmd), d, &dl, &sw);
	explicit_bzero(cmd, sizeof(cmd));
	if (rc)
		goto out;
	if (sw == 0x9862) {
		detail(r, "the card refused AUTN (MAC)");
		rc = CARD_E_MAC;
		goto out;
	}
	if (!sw_ok(sw) || dl < 2) {
		detail(r, "AUTHENTICATE: %04X", sw);
		rc = CARD_E_SIM_TRANSPORT;
		goto out;
	}
	if (d[0] == 0xdc && dl >= 2 + CARD_AUTS_LEN && d[1] == CARD_AUTS_LEN) {
		memcpy(out->auts, d + 2, CARD_AUTS_LEN);
		rc = CARD_SYNC;
	} else if (d[0] == 0xdb) {
		/* DB, RES, CK, IK (and Kc) */
		size_t p = 1, l;

		l = d[p++];
		if (l < 4 || l > CARD_RES_MAX || p + l > dl)
			goto bad;
		memcpy(out->res, d + p, l);
		out->res_len = l;
		p += l;
		if (p >= dl || d[p] != CARD_CK_LEN || p + 1 + CARD_CK_LEN > dl)
			goto bad;
		memcpy(out->ck, d + p + 1, CARD_CK_LEN);
		p += 1 + CARD_CK_LEN;
		if (p >= dl || d[p] != CARD_IK_LEN || p + 1 + CARD_IK_LEN > dl)
			goto bad;
		memcpy(out->ik, d + p + 1, CARD_IK_LEN);
		rc = 0;
	} else {
bad:
		detail(r, "AUTHENTICATE: an answer we do not understand");
		rc = CARD_E_PROTOCOL;
	}
	out->generation = r->generation;
out:
	explicit_bzero(d, sizeof(d));
	return rc;
}

static void r_close(struct card *c)
{
	struct card_rsim *r = (struct card_rsim *)c;

	helper_stop(r);
	free(r);
}

static const struct card_ops ops = {
	.identity = r_identity,
	.aka = r_aka,
	.close = r_close,
};

struct card *card_rsim_open(const struct card_conf *conf, const char *rest, int *err)
{
	struct card_rsim *r;

	*err = CARD_E_CONFIG;
	if (!*rest || strlen(rest) >= sizeof(r->spec) || strpbrk(rest, "\r\n"))
		return NULL;
	r = calloc(1, sizeof(*r));
	if (!r)
		return NULL;
	r->c.ops = &ops;
	snprintf(r->bin, sizeof(r->bin), "%s", conf->rsim_card && *conf->rsim_card ? conf->rsim_card : "rsim-card");
	snprintf(r->spec, sizeof(r->spec), "%s", rest);
	r->pid = -1;
	r->to = r->from = -1;
	r->generation = 1;
	/* the helper starts with the first request: open fails only on config */
	*err = CARD_OK;
	return &r->c;
}
