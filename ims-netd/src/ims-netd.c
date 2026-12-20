/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 André Valentin <avalentin@marcant.net> */
/*
 * ims-netd: the root helper of asterisk-ims: the lines' cards behind the
 * control socket (ctl.h), so that charon's ext-aka (through ims-netctl)
 * gets its AKA, and the lines' tunnels (tunnel.h): the netns, the XFRM
 * interface, the connection over vici and its monitoring; for the SIP side
 * the IMS-AKA (RES only, CK/IK stay here), the sec-agree SAs and the
 * sockets inside the line's netns (passed over SCM_RIGHTS).
 *
 *   ims-netd [-c /etc/ims-netd/ims-netd.conf] [-t]
 *
 * -t checks the setup and exits: the configuration, charon (vici and the
 * plugins), each line's card and its ePDG; 0 when everything is in order.
 *
 * One request at a time: the card answers one AKA at a time anyway, and a
 * request blocks for well under a second. Logs to stderr (journald); never
 * key material, never the IMSI.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <grp.h>
#include <getopt.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <netinet/in.h>

#include <curl/curl.h>

#include "card.h"
#include "conf.h"
#include "ctl.h"
#include "log.h"
#include "tunnel.h"
#include "vici.h"

#define CONF_DEFAULT "/etc/ims-netd/ims-netd.conf"

struct line {
	const struct line_conf *conf;
	struct card *card;
	int open_err;               /* why card is NULL */
	struct card_identity id;
	int id_ok;
	int last_err;
	char last_detail[160];
	/* the keys of the last IMS-AKA, for sa-apply (TS 33.203: only the
	 * SAs use them); wiped when used or after IMS_KEYS_TTL_S */
	uint8_t ims_ck[CARD_CK_LEN], ims_ik[CARD_IK_LEN];
	time_t ims_keys_at;
};

#define IMS_KEYS_TTL_S 30

static struct conf conf;
static struct line lines[CONF_MAX_LINES];
static struct tunnels tunnels;
static volatile sig_atomic_t stop;

void logmsg(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
}

static void on_signal(int sig)
{
	(void)sig;
	stop = 1;
}

static void note(struct line *l, int err)
{
	l->last_err = err;
	snprintf(l->last_detail, sizeof(l->last_detail), "%s", l->card ? card_detail(l->card) : "");
}

static int line_open(struct line *l)
{
	char pw[512], err[256];
	struct card_conf cc = {
		.uri = l->conf->card,
		.username = l->conf->username,
		.tls_sha256 = l->conf->tls_sha256,
		.session_timeout = l->conf->session_timeout,
		.rsim_card = l->conf->rsim_card,
	};

	if (l->card)
		return 0;
	if (!strncmp(l->conf->card, "wwand:", 6)) {
		if (conf_password(l->conf, pw, sizeof(pw), err, sizeof(err)) < 0) {
			logmsg("[%s] %s", l->conf->name, err);
			l->open_err = CARD_E_CONFIG;
			return -1;
		}
		cc.password = pw;
	}
	l->card = card_open(&cc, &l->open_err);
	explicit_bzero(pw, sizeof(pw));
	if (!l->card) {
		logmsg("[%s] card '%s' cannot be opened: %s", l->conf->name, l->conf->card,
			card_strerror(l->open_err));
		return -1;
	}
	return 0;
}

static int line_index(const struct line *l)
{
	return (int)(l - lines);
}

static int line_identity(struct line *l)
{
	int err;

	if (line_open(l) < 0)
		return l->open_err;
	err = card_identity(l->card, &l->id);
	note(l, err);
	l->id_ok = err == CARD_OK;
	if (conf.tunnel) {
		if (l->id_ok)
			tunnel_identity(&tunnels, line_index(l), &l->id);
		else if (err == CARD_E_NO_CARD || err == CARD_E_NO_MODEM || err == CARD_E_CARD_LENT ||
			 err == CARD_E_NOT_ALLOWED)
			tunnel_drop(&tunnels, line_index(l), card_strerror(err));
	}
	if (err != CARD_OK)
		logmsg("[%s] identity: %s %s", l->conf->name, card_strerror(err), card_detail(l->card));
	else
		logmsg("[%s] identity: card ok, mnc_digits %d, generation %llu", l->conf->name,
			l->id.mnc_digits, (unsigned long long)l->id.generation);
	return err;
}

/*
 * The IMSI in an EAP-AKA permanent identity "0<IMSI>@realm" (TS 23.003
 * 19.3.2: the leading '0' is the identity type, charon always sends it), or
 * a bare IMSI without a realm.
 */
static int imsi_of(const char *ident, char *out, size_t len)
{
	const char *p = ident, *at = strchr(ident, '@');
	size_t n;

	if (at) {
		if (*p != '0')
			return -1;
		p++;
	}
	n = at ? (size_t)(at - p) : strlen(p);
	if (n < 6 || n > 15 || n >= len)
		return -1;
	for (size_t i = 0; i < n; i++)
		if (p[i] < '0' || p[i] > '9')
			return -1;
	memcpy(out, p, n);
	out[n] = 0;
	return 0;
}

static struct line *line_by_imsi(const char *imsi)
{
	for (int i = 0; i < conf.n_lines; i++)
		if (lines[i].id_ok && !strcmp(lines[i].id.imsi, imsi))
			return &lines[i];
	/* a miss: a card may have been swapped, or not been readable yet; read
	 * every line again (a card's generation tells us that later, too) */
	for (int i = 0; i < conf.n_lines; i++)
		if (line_identity(&lines[i]) == CARD_OK && !strcmp(lines[i].id.imsi, imsi))
			return &lines[i];
	return NULL;
}

static struct line *line_by_name(const char *name)
{
	for (int i = 0; i < conf.n_lines; i++)
		if (!strcmp(lines[i].conf->name, name))
			return &lines[i];
	return NULL;
}

static int reply_err(char *out, size_t len, int err, unsigned retry_ms)
{
	if (retry_ms)
		return snprintf(out, len, "ERR %s %u\n", card_strerror(err), retry_ms);
	return snprintf(out, len, "ERR %s\n", card_strerror(err));
}

static int do_aka(char *args, char *out, size_t len)
{
	char *ident = strtok(args, " "), *rh = strtok(NULL, " "), *ah = strtok(NULL, " ");
	uint8_t rand[CARD_RAND_LEN], autn[CARD_AUTN_LEN];
	char imsi[16], res[2 * CARD_RES_MAX + 1], ck[2 * CARD_CK_LEN + 1], ik[2 * CARD_IK_LEN + 1];
	struct card_aka a;
	struct line *l;
	unsigned retry = 0;
	int err, n;

	if (!ident || !rh || !ah || strtok(NULL, " ") || imsi_of(ident, imsi, sizeof(imsi)) < 0 ||
	    card_hex_decode(rh, rand, sizeof(rand)) < 0 || card_hex_decode(ah, autn, sizeof(autn)) < 0)
		return reply_err(out, len, CARD_E_INVALID, 0);

	l = line_by_imsi(imsi);
	explicit_bzero(imsi, sizeof(imsi));
	if (!l) {
		logmsg("aka: no line has a card with that IMSI");
		return reply_err(out, len, CARD_E_NO_CARD, 0);
	}

	err = card_aka(l->card, rand, autn, &a, &retry);
	note(l, err);
	if (err == CARD_OK) {
		card_hex_encode(a.res, a.res_len, res);
		card_hex_encode(a.ck, CARD_CK_LEN, ck);
		card_hex_encode(a.ik, CARD_IK_LEN, ik);
		n = snprintf(out, len, "RES %s\nCK %s\nIK %s\n", res, ck, ik);
		explicit_bzero(res, sizeof(res));
		explicit_bzero(ck, sizeof(ck));
		explicit_bzero(ik, sizeof(ik));
		logmsg("[%s] aka: RES, CK, IK", l->conf->name);
	} else if (err == CARD_SYNC) {
		card_hex_encode(a.auts, CARD_AUTS_LEN, res);
		n = snprintf(out, len, "AUTS %s\n", res);
		explicit_bzero(res, sizeof(res));
		logmsg("[%s] aka: sequence out of sync, AUTS", l->conf->name);
	} else {
		n = reply_err(out, len, err, retry);
		logmsg("[%s] aka: %s %s", l->conf->name, card_strerror(err), card_detail(l->card));
		/* the card may have changed: read it again next time */
		if (err == CARD_E_NO_CARD || err == CARD_E_NO_MODEM || err == CARD_E_CARD_LENT)
			l->id_ok = 0;
	}
	/* the card changed since we read it (a swap): read it again next time */
	if (a.generation && l->id.generation && a.generation != l->id.generation) {
		logmsg("[%s] the card changed (generation): reading it again", l->conf->name);
		l->id_ok = 0;
	}
	if (err == CARD_E_MAC)
		l->id_ok = 0;
	card_aka_wipe(&a);
	return n;
}

static int do_identity(char *args, char *out, size_t len)
{
	struct line *l = line_by_name(args);
	int err;

	if (!l)
		return snprintf(out, len, "ERR no_such_line\n");
	err = line_identity(l);
	if (err != CARD_OK)
		return reply_err(out, len, err, 0);
	return snprintf(out, len, "OK imsi=%s iccid=%s mnc_digits=%d imei=%s generation=%llu\n",
		l->id.imsi, l->id.iccid, l->id.mnc_digits, l->id.imei,
		(unsigned long long)l->id.generation);
}

/* config <line>: the tunnel keys in effect for the line's card, each with
 * its layer (conf_tunnel_effective); before the card is known, without the
 * SIM sections */
static int do_config(char *args, char *out, size_t len)
{
	struct line *l = line_by_name(args);
	struct tunnel_eff e;
	char epdg[256];
	int n;

	if (!l)
		return snprintf(out, len, "ERR no_such_line\n");
	conf_tunnel_effective(&conf, l->conf, l->id.imsi, l->id.iccid, &e);
	if (e.epdg[0] || !l->id.imsi[0])
		snprintf(epdg, sizeof(epdg), "%s", e.epdg[0] ? e.epdg : "(from the IMSI)");
	else
		tunnel_epdg_name(&conf, l->conf, &l->id, epdg, sizeof(epdg));
	n = snprintf(out, len, "OK %s%s\n", l->conf->name,
		l->id.imsi[0] ? "" : " (no card yet: SIM sections not applied)");
	n += snprintf(out + n, len > (size_t)n ? len - (size_t)n : 0, "epdg\t%s\t%s\n", epdg, e.origin[TK_EPDG]);
	n += snprintf(out + n, len > (size_t)n ? len - (size_t)n : 0, "apn\t%s\t%s\n", e.apn, e.origin[TK_APN]);
	n += snprintf(out + n, len > (size_t)n ? len - (size_t)n : 0, "ike_proposals\t%s\t%s\n",
		e.ike_proposals, e.origin[TK_IKE]);
	n += snprintf(out + n, len > (size_t)n ? len - (size_t)n : 0, "esp_proposals\t%s\t%s\n",
		e.esp_proposals[0] ? e.esp_proposals : "(strongSwan's)", e.origin[TK_ESP]);
	n += snprintf(out + n, len > (size_t)n ? len - (size_t)n : 0, "dpd\t%d\t%s\n", e.dpd_s, e.origin[TK_DPD]);
	return n;
}

static void ims_keys_wipe(struct line *l)
{
	explicit_bzero(l->ims_ck, sizeof(l->ims_ck));
	explicit_bzero(l->ims_ik, sizeof(l->ims_ik));
	l->ims_keys_at = 0;
}

/* imsaka <line> <RAND> <AUTN>: the IMS-AKA of a REGISTER's 401 (RFC 3310) */
static int do_imsaka(char *args, char *out, size_t len)
{
	char *name = strtok(args, " "), *rh = strtok(NULL, " "), *ah = strtok(NULL, " ");
	uint8_t rand[CARD_RAND_LEN], autn[CARD_AUTN_LEN];
	char hex[2 * CARD_RES_MAX + 1];
	struct card_aka a;
	struct line *l = name ? line_by_name(name) : NULL;
	unsigned retry = 0;
	int err, n;

	if (!l)
		return snprintf(out, len, "ERR no_such_line\n");
	if (!rh || !ah || strtok(NULL, " ") ||
	    card_hex_decode(rh, rand, sizeof(rand)) < 0 || card_hex_decode(ah, autn, sizeof(autn)) < 0)
		return reply_err(out, len, CARD_E_INVALID, 0);
	if (!l->card && line_open(l) < 0)
		return reply_err(out, len, l->open_err, 0);

	ims_keys_wipe(l);
	err = card_aka(l->card, rand, autn, &a, &retry);
	note(l, err);
	if (err == CARD_OK) {
		/* kept for sa-apply only: without tunnels there is none */
		if (conf.tunnel) {
			memcpy(l->ims_ck, a.ck, CARD_CK_LEN);
			memcpy(l->ims_ik, a.ik, CARD_IK_LEN);
			l->ims_keys_at = time(NULL);
		}
		card_hex_encode(a.res, a.res_len, hex);
		n = snprintf(out, len, "RES %s\n", hex);
		logmsg("[%s] ims-aka: RES%s", l->conf->name, conf.tunnel ? " (CK/IK kept for sec-agree)" : "");
	} else if (err == CARD_SYNC) {
		card_hex_encode(a.auts, CARD_AUTS_LEN, hex);
		n = snprintf(out, len, "AUTS %s\n", hex);
		logmsg("[%s] ims-aka: sequence out of sync, AUTS", l->conf->name);
	} else {
		n = reply_err(out, len, err, retry);
		logmsg("[%s] ims-aka: %s %s", l->conf->name, card_strerror(err), card_detail(l->card));
		if (err == CARD_E_NO_CARD || err == CARD_E_NO_MODEM || err == CARD_E_CARD_LENT ||
		    err == CARD_E_MAC)
			l->id_ok = 0;
	}
	if (a.generation && l->id.generation && a.generation != l->id.generation) {
		logmsg("[%s] the card changed (generation): reading it again", l->conf->name);
		l->id_ok = 0;
	}
	explicit_bzero(hex, sizeof(hex));
	card_aka_wipe(&a);
	return n;
}

static int parse_u(const char *s, unsigned long max, unsigned long *v)
{
	char *end;

	if (!s || !*s)
		return -1;
	errno = 0;
	*v = strtoul(s, &end, 10);
	return (errno || *end || *v > max) ? -1 : 0;
}

static int line_slot(char **name, char **slot, struct line **l, int *k, char *out, size_t len, int *n)
{
	unsigned long v;

	*l = *name ? line_by_name(*name) : NULL;
	if (!*l) {
		*n = snprintf(out, len, "ERR no_such_line\n");
		return -1;
	}
	if (parse_u(*slot, SECAGREE_SLOTS - 1, &v)) {
		*n = snprintf(out, len, "ERR invalid\n");
		return -1;
	}
	*k = (int)v;
	return 0;
}

/* a kernel error as one ERR name (ctl.h); the text goes to the log */
static int reply_sys(char *out, size_t len, const char *what, int rc)
{
	if (rc == -ENETDOWN)
		return snprintf(out, len, "ERR tunnel_down\n");
	if (rc == -EEXIST)
		return snprintf(out, len, "ERR conflict\n");
	if (rc == -EADDRINUSE)
		return snprintf(out, len, "ERR addr_in_use\n");
	logmsg("%s: %s", what, strerror(-rc));
	return snprintf(out, len, "ERR %s\n", what);
}

/* sa-reserve <line> <slot> <P-CSCF> <port_uc> <port_us> */
static int do_sa_reserve(char *args, char *out, size_t len)
{
	char *name = strtok(args, " "), *slot = strtok(NULL, " "), *pc = strtok(NULL, " ");
	char *puc = strtok(NULL, " "), *pus = strtok(NULL, " ");
	unsigned long uc, us;
	union ims_addr ue, pcscf;
	struct secagree_nl nl;
	struct line *l;
	int k, n, fam, rc;

	if (line_slot(&name, &slot, &l, &k, out, len, &n))
		return n;
	fam = pc ? ims_addr_parse(pc, &pcscf) : -1;
	if (fam < 0 || parse_u(puc, 65535, &uc) || parse_u(pus, 65535, &us) || !uc || !us || uc == us ||
	    strtok(NULL, " "))
		return snprintf(out, len, "ERR invalid\n");
	rc = tunnel_secagree_nl(&tunnels, line_index(l), &nl);
	if (!rc)
		rc = tunnel_ue_addr(&tunnels, line_index(l), fam, &ue);
	if (rc)
		return reply_sys(out, len, "xfrm", rc);
	{
		struct secagree_set *sa = tunnels.t[line_index(l)].sa, *s = &sa[k], fresh = {
			.state = SA_NONE, .family = fam, .ue = ue, .pc = pcscf,
			.port_uc = (uint16_t)uc, .port_us = (uint16_t)us,
		};

		/* the other slot's rows stay its own */
		if (secagree_conflict(&fresh, &sa[1 - k])) {
			logmsg("[%s] sec-agree slot %d: ports %lu/%lu clash with slot %d", l->conf->name,
				k, uc, us, 1 - k);
			return snprintf(out, len, "ERR conflict\n");
		}
		/* reserved aside first: a refused request leaves the slot as it was */
		memset(&fresh, 0, sizeof(fresh));
		rc = secagree_reserve(&nl, &fresh, fam, &ue, &pcscf, (uint16_t)uc, (uint16_t)us,
			0x1500 + 0x10 * (uint32_t)line_index(l) + 4 * (uint32_t)k);
		if (rc)
			return reply_sys(out, len, "xfrm", rc);
		/* a slot taken again: what it held goes now */
		secagree_clear(&nl, s);
		*s = fresh;
		logmsg("[%s] sec-agree slot %d: SPIs reserved, ports %lu/%lu", l->conf->name, k, uc, us);
		return snprintf(out, len, "OK spi_uc=%u spi_us=%u\n", s->spi_uc, s->spi_us);
	}
}

/* sa-apply <line> <slot> <alg> <ealg> <spi_pc> <spi_ps> <port_pc> <port_ps> */
static int do_sa_apply(char *args, char *out, size_t len)
{
	char *name = strtok(args, " "), *slot = strtok(NULL, " "), *alg = strtok(NULL, " ");
	char *ealg = strtok(NULL, " "), *spc = strtok(NULL, " "), *sps = strtok(NULL, " ");
	char *ppc = strtok(NULL, " "), *pps = strtok(NULL, " ");
	unsigned long spi_pc, spi_ps, pc, ps;
	struct secagree_nl nl;
	const char *step;
	struct line *l;
	int k, n, rc;

	if (line_slot(&name, &slot, &l, &k, out, len, &n))
		return n;
	if (!secagree_alg_ok(alg) || !secagree_ealg_ok(ealg) || parse_u(spc, 0xffffffffUL, &spi_pc) ||
	    parse_u(sps, 0xffffffffUL, &spi_ps) || parse_u(ppc, 65535, &pc) || parse_u(pps, 65535, &ps) ||
	    !spi_pc || !spi_ps || !pc || !ps || pc == ps || strtok(NULL, " "))
		return snprintf(out, len, "ERR invalid\n");
	if (!l->ims_keys_at || time(NULL) - l->ims_keys_at > IMS_KEYS_TTL_S) {
		ims_keys_wipe(l);
		return snprintf(out, len, "ERR no_keys\n");
	}
	rc = tunnel_secagree_nl(&tunnels, line_index(l), &nl);
	if (rc) {
		ims_keys_wipe(l);
		return reply_sys(out, len, "xfrm", rc);
	}
	{
		struct secagree_set *sa = tunnels.t[line_index(l)].sa, probe = sa[k];

		probe.spi_pc = (uint32_t)spi_pc;
		probe.spi_ps = (uint32_t)spi_ps;
		probe.port_pc = (uint16_t)pc;
		probe.port_ps = (uint16_t)ps;
		if (sa[k].state == SA_RESERVED && secagree_conflict(&probe, &sa[1 - k])) {
			ims_keys_wipe(l);
			logmsg("[%s] sec-agree slot %d: clashes with slot %d", l->conf->name, k, 1 - k);
			return snprintf(out, len, "ERR conflict\n");
		}
	}
	rc = secagree_apply(&nl, &tunnels.t[line_index(l)].sa[k], alg, ealg, (uint32_t)spi_pc,
		(uint32_t)spi_ps, (uint16_t)pc, (uint16_t)ps, l->ims_ck, l->ims_ik, &step);
	ims_keys_wipe(l);
	if (rc == -EALREADY)
		return snprintf(out, len, "ERR not_reserved\n");
	if (rc) {
		logmsg("[%s] sec-agree slot %d: %s: %s", l->conf->name, k, step, strerror(-rc));
		return reply_sys(out, len, "xfrm", rc);
	}
	logmsg("[%s] sec-agree slot %d: 4 SAs, %s/%s, P-CSCF ports %lu/%lu", l->conf->name, k, alg, ealg,
		pc, ps);
	return snprintf(out, len, "OK\n");
}

/* sa-clear <line> <slot> */
static int do_sa_clear(char *args, char *out, size_t len)
{
	char *name = strtok(args, " "), *slot = strtok(NULL, " ");
	struct secagree_nl nl;
	struct line *l;
	int k, n;

	if (line_slot(&name, &slot, &l, &k, out, len, &n))
		return n;
	if (tunnels.t[line_index(l)].sa[k].state == SA_NONE)
		return snprintf(out, len, "OK\n");
	/* a tunnel that went down took its sets with it (tunnel.c): a set
	 * left here without one would be a bug, not the client's business */
	n = tunnel_secagree_nl(&tunnels, line_index(l), &nl);
	if (n)
		return reply_sys(out, len, "xfrm", n);
	secagree_clear(&nl, &tunnels.t[line_index(l)].sa[k]);
	logmsg("[%s] sec-agree slot %d: removed", l->conf->name, k);
	return snprintf(out, len, "OK\n");
}

/* socket <line> <udp|tcp> <4|6> <port>: an fd of the line's netns */
static int do_socket(char *args, char *out, size_t len, int *fd)
{
	char *name = strtok(args, " "), *kind = strtok(NULL, " "), *fam = strtok(NULL, " ");
	char *port = strtok(NULL, " "), *any = strtok(NULL, " ");
	struct line *l = name ? line_by_name(name) : NULL;
	unsigned long p;
	int type, family;

	if (!l)
		return snprintf(out, len, "ERR no_such_line\n");
	type = kind && !strcmp(kind, "udp") ? SOCK_DGRAM : kind && !strcmp(kind, "tcp") ? SOCK_STREAM : -1;
	family = fam && !strcmp(fam, "4") ? AF_INET : fam && !strcmp(fam, "6") ? AF_INET6 : -1;
	if (type < 0 || family < 0 || parse_u(port, 65535, &p) || !p || (any && strcmp(any, "any"))
	    || strtok(NULL, " "))
		return snprintf(out, len, "ERR invalid\n");
	*fd = tunnel_socket(&tunnels, line_index(l), family, type, (uint16_t)p, !!any);
	if (*fd < 0) {
		int rc = *fd;

		*fd = -1;
		return reply_sys(out, len, "socket", rc);
	}
	return snprintf(out, len, "OK\n");
}

static int do_status(char *out, size_t len)
{
	int n = snprintf(out, len, "OK\n");

	for (int i = 0; i < conf.n_lines && n > 0 && (size_t)n < len; i++) {
		struct line *l = &lines[i];
		int err = l->card ? l->last_err : l->open_err;
		char tun[1024] = "";

		if (conf.tunnel)
			tunnel_status(&tunnels, i, tun, sizeof(tun));
		n += snprintf(out + n, len - (size_t)n, "%s card=%s%s%s%s%s\n", l->conf->name,
			card_strerror(err), l->last_detail[0] ? " detail=\"" : "", l->last_detail,
			l->last_detail[0] ? "\"" : "", tun[0] ? " " : "");
		if ((size_t)n < len && tun[0]) {
			n--;            /* before the newline */
			n += snprintf(out + n, len - (size_t)n, "%s\n", tun);
		}
	}
	return n;
}

static void serve(int cfd)
{
	char in[CTL_MSG_MAX], out[CTL_MSG_MAX];
	struct ucred cred = { .uid = (uid_t)-1 };
	socklen_t cl = sizeof(cred);
	ssize_t got;
	int n, fd = -1, own;

	/* who may connect at all is the socket's mode (0600, or 0660 with
	 * [general] group): our own uid and root (charon's ext-aka runs
	 * ims-netctl as root) may do all, the group (Asterisk) all but aka,
	 * which hands out CK/IK */
	if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &cl) < 0) {
		logmsg("ctl: no peer credentials: %s", strerror(errno));
		return;
	}
	own = cred.uid == geteuid() || cred.uid == 0;
	{
		/* a client that connects and says nothing must not stall us */
		struct timeval tv = { .tv_sec = 2 };

		setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
		setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
	}
	got = recv(cfd, in, sizeof(in) - 1, 0);
	if (got <= 0)
		return;
	in[got] = 0;
	in[strcspn(in, "\r\n")] = 0;

	if (!strncmp(in, "aka ", 4) && !own) {
		logmsg("ctl: aka refused to uid %d (root only)", (int)cred.uid);
		n = snprintf(out, sizeof(out), "ERR not_allowed\n");
	} else if (!strncmp(in, "aka ", 4))
		n = do_aka(in + 4, out, sizeof(out));
	else if (!strncmp(in, "identity ", 9))
		n = do_identity(in + 9, out, sizeof(out));
	else if (!strcmp(in, "status"))
		n = do_status(out, sizeof(out));
	else if (!strncmp(in, "config ", 7))
		n = do_config(in + 7, out, sizeof(out));
	else if (!strncmp(in, "imsaka ", 7))
		n = do_imsaka(in + 7, out, sizeof(out));
	else if (!strncmp(in, "sa-reserve ", 11))
		n = conf.tunnel ? do_sa_reserve(in + 11, out, sizeof(out)) : snprintf(out, sizeof(out), "ERR tunnel_down\n");
	else if (!strncmp(in, "sa-apply ", 9))
		n = conf.tunnel ? do_sa_apply(in + 9, out, sizeof(out)) : snprintf(out, sizeof(out), "ERR tunnel_down\n");
	else if (!strncmp(in, "sa-clear ", 9))
		n = conf.tunnel ? do_sa_clear(in + 9, out, sizeof(out)) : snprintf(out, sizeof(out), "ERR tunnel_down\n");
	else if (!strncmp(in, "socket ", 7))
		n = conf.tunnel ? do_socket(in + 7, out, sizeof(out), &fd) : snprintf(out, sizeof(out), "ERR tunnel_down\n");
	else
		n = snprintf(out, sizeof(out), "ERR unknown_request\n");
	explicit_bzero(in, sizeof(in));

	if (n > 0 && (size_t)n >= sizeof(out))
		n = (int)sizeof(out) - 1;
	if (n > 0) {
		/* the answer, with the socket of a `socket` request attached */
		union {
			struct cmsghdr h;
			char buf[CMSG_SPACE(sizeof(int))];
		} cm;
		struct iovec iov = { .iov_base = out, .iov_len = (size_t)n };
		struct msghdr mh = { .msg_iov = &iov, .msg_iovlen = 1 };

		if (fd >= 0) {
			memset(&cm, 0, sizeof(cm));
			mh.msg_control = cm.buf;
			mh.msg_controllen = sizeof(cm.buf);
			CMSG_FIRSTHDR(&mh)->cmsg_level = SOL_SOCKET;
			CMSG_FIRSTHDR(&mh)->cmsg_type = SCM_RIGHTS;
			CMSG_FIRSTHDR(&mh)->cmsg_len = CMSG_LEN(sizeof(int));
			memcpy(CMSG_DATA(CMSG_FIRSTHDR(&mh)), &fd, sizeof(int));
		}
		if (sendmsg(cfd, &mh, MSG_NOSIGNAL) < 0)
			logmsg("ctl: send: %s", strerror(errno));
	}
	if (fd >= 0)
		close(fd);
	explicit_bzero(out, sizeof(out));
}

static int ctl_listen(const char *path, gid_t gid)
{
	struct sockaddr_un sa = { .sun_family = AF_UNIX };
	char dir[sizeof(sa.sun_path)], *slash;
	int fd, own_dir = 0;

	if (strlen(path) >= sizeof(sa.sun_path)) {
		logmsg("socket path too long: %s", path);
		return -1;
	}
	snprintf(dir, sizeof(dir), "%s", path);
	slash = strrchr(dir, '/');
	if (slash && slash != dir) {
		struct stat st;

		*slash = 0;
		if (mkdir(dir, 0700) == 0)
			own_dir = 1;
		else if (errno != EEXIST) {
			logmsg("%s: %s", dir, strerror(errno));
			return -1;
		}
		/* the directory must be ours and closed to others */
		if (lstat(dir, &st) < 0 || !S_ISDIR(st.st_mode) || st.st_uid != geteuid() ||
		    (st.st_mode & 022)) {
			logmsg("%s: must be a directory of ours, not writable by others", dir);
			return -1;
		}
	}
	memcpy(sa.sun_path, path, strlen(path) + 1);
	fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -1;
	/* a running ims-netd keeps its socket */
	if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
		logmsg("%s: another ims-netd is running", path);
		close(fd);
		return -1;
	}
	close(fd);
	fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -1;
	unlink(path);
	/* umask 077 (main): the socket is 0600 from the start */
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0 || listen(fd, 8) < 0) {
		logmsg("%s: %s", path, strerror(errno));
		close(fd);
		return -1;
	}
	/* [general] group: the socket 0660 for it, and its directory 0750 when
	 * that is ours alone (made here, or the unit's RuntimeDirectory), never
	 * a shared one such as /run */
	if (slash && slash != dir && !strcmp(dir, CTL_SOCKET_DIR))
		own_dir = 1;
	if (gid != (gid_t)-1 && !own_dir && slash && slash != dir)
		logmsg("%s: not ims-netd's own directory: the group needs access to it already", dir);
	if (gid != (gid_t)-1 &&
	    ((own_dir && (chown(dir, (uid_t)-1, gid) < 0 || chmod(dir, 0750) < 0)) ||
	     chown(path, (uid_t)-1, gid) < 0 || chmod(path, 0660) < 0)) {
		logmsg("%s: group access: %s", path, strerror(errno));
		close(fd);
		return -1;
	}
	return fd;
}

static void row(int ok, const char *what, const char *fmt, ...)
	__attribute__((format(printf, 3, 4)));

static int check_failures;

static void row(int ok, const char *what, const char *fmt, ...)
{
	va_list ap;

	printf("%s  %-28s ", ok ? "ok  " : "FAIL", what);
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	printf("\n");
	if (!ok)
		check_failures++;
}

/* ims-netd -t: what an admin wants to know before starting it */
static int check_setup(const char *conf_path)
{
	static const char *const plugins[] = { "eap-aka", "fips-prf", "ext-aka", "epdg-idr", "ims-pcscf", "vici" };
	struct vici_node *resp = NULL;
	int fd;

	row(1, "configuration", "%s: %d line(s)", conf_path, conf.n_lines);

	if (conf.tunnel) {
		fd = vici_connect(conf.vici);
		if (fd < 0) {
			row(0, "charon", "no vici socket %s: %s (is charon-systemd running?)", conf.vici,
				strerror(-fd));
		} else {
			if (vici_request(fd, "stats", NULL, &resp) < 0 || !resp) {
				row(0, "charon", "no answer on %s", conf.vici);
			} else {
				struct vici_node *pl = vn_child(resp, "plugins");

				for (size_t k = 0; k < sizeof(plugins) / sizeof(plugins[0]); k++) {
					int found = 0;

					for (struct vici_node *v = pl ? pl->child : NULL; v && !found; v = v->next)
						found = v->value && !strcmp(v->value, plugins[k]);
					row(found, "charon plugin", "%s%s", plugins[k], found ? "" :
						!strcmp(plugins[k], "fips-prf") ? " missing: install libstrongswan-extra-plugins" :
						!strcmp(plugins[k], "eap-aka") ? " missing: install libcharon-extra-plugins" :
						" missing: install strongswan-ims-plugins, then restart charon");
				}
				vici_node_free(resp);
			}
			close(fd);
		}
	}

	for (int i = 0; i < conf.n_lines; i++) {
		struct line *l = &lines[i];
		char what[96], epdg[256], err[256];
		int e;

		l->conf = &conf.lines[i];
		snprintf(what, sizeof(what), "[%s] card", l->conf->name);
		/* a systemd credential is there only inside the unit */
		if (l->conf->password_credential[0] && !getenv("CREDENTIALS_DIRECTORY") &&
		    !strncmp(l->conf->card, "wwand:", 6)) {
			printf("skip  %-28s password_credential: run the check inside the unit:\n"
			       "      %-28s systemd-run --pipe --wait -p LoadCredential=... ims-netd -t\n",
			       what, "");
			continue;
		}
		if (line_open(l) < 0) {
			row(0, what, "%s: %s", l->conf->card, card_strerror(l->open_err));
			continue;
		}
		e = card_identity(l->card, &l->id);
		if (e != CARD_OK) {
			row(0, what, "%s: %s %s", l->conf->card, card_strerror(e), card_detail(l->card));
			continue;
		}
		row(1, what, "SIM of %.3s/%.*s (MNC %d digits)", l->id.imsi, l->id.mnc_digits, l->id.imsi + 3,
			l->id.mnc_digits);
		if (!conf.tunnel)
			continue;
		snprintf(what, sizeof(what), "[%s] ePDG", l->conf->name);
		tunnel_epdg_name(&conf, l->conf, &l->id, epdg, sizeof(epdg));
		if (tunnel_epdg_check(epdg, err, sizeof(err)))
			row(0, what, "%s", err);
		else
			row(1, what, "%s resolves", epdg);
	}
	printf("%s\n", check_failures ? "problems found" : "everything in order");
	return check_failures ? 1 : 0;
}

int main(int argc, char **argv)
{
	const char *conf_path = CONF_DEFAULT;
	char err[512];
	struct sigaction sa = { .sa_handler = on_signal };
	int opt, lfd, check = 0;

	while ((opt = getopt(argc, argv, "c:th")) != -1) {
		switch (opt) {
		case 'c':
			conf_path = optarg;
			break;
		case 't':
			check = 1;
			break;
		default:
			fprintf(stderr, "usage: %s [-c config] [-t]\n", argv[0]);
			return opt == 'h' ? 0 : 2;
		}
	}
	if (conf_load(conf_path, &conf, err, sizeof(err)) < 0) {
		logmsg("%s", err);
		return 1;
	}
	umask(077);
	/* no core dumps: libcurl's, OpenSSL's and json-c's buffers are not wiped */
	prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
	curl_global_init(CURL_GLOBAL_DEFAULT);
	if (check)
		return check_setup(conf_path);

	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGINT, &sa, NULL);
	signal(SIGPIPE, SIG_IGN);

	{
		gid_t gid = (gid_t)-1;

		if (conf.group[0]) {
			struct group *g = getgrnam(conf.group);
			char *end;
			unsigned long n = strtoul(conf.group, &end, 10);

			/* a name, or a number (a gid without a name) */
			if (g)
				gid = g->gr_gid;
			else if (*end || end == conf.group || n >= (gid_t)-1) {
				logmsg("group %s: no such group", conf.group);
				return 1;
			} else
				gid = (gid_t)n;
		}
		lfd = ctl_listen(conf.socket, gid);
	}
	if (lfd < 0)
		return 1;

	if (conf.tunnel) {
		tunnels_init(&tunnels, &conf);
		tunnels_net_setup(&tunnels);
	}
	for (int i = 0; i < conf.n_lines; i++) {
		lines[i].conf = &conf.lines[i];
		line_identity(&lines[i]);
	}
	logmsg("ims-netd: %d line(s), control socket %s%s", conf.n_lines, conf.socket,
		conf.tunnel ? "" : ", no tunnels");

	while (!stop) {
		struct pollfd p[2 + CONF_MAX_LINES] = { { .fd = lfd, .events = POLLIN } };
		int timeout = -1, np = 1, cfd;

		/* IMS-AKA keys nobody used: gone at their deadline, which also
		 * bounds the wait */
		int key_ms = -1;

		for (int i = 0; i < conf.n_lines; i++) {
			time_t left;

			if (!lines[i].ims_keys_at)
				continue;
			left = lines[i].ims_keys_at + IMS_KEYS_TTL_S + 1 - time(NULL);
			if (left <= 0)
				ims_keys_wipe(&lines[i]);
			else if (key_ms < 0 || left * 1000 < key_ms)
				key_ms = (int)left * 1000;
		}

		if (conf.tunnel) {
			/* lines whose card was not readable: try again now and then */
			static time_t id_retry;
			time_t now = time(NULL);

			if (now >= id_retry) {
				for (int i = 0; i < conf.n_lines; i++)
					if (!lines[i].id_ok)
						line_identity(&lines[i]);
				id_retry = now + 30;
			}
			timeout = tunnels_tick(&tunnels, now);
			if (timeout > 30000)
				timeout = 30000;
			np += tunnels_poll_fds(&tunnels, p + 1, (int)(sizeof(p) / sizeof(p[0])) - 1);
		}
		if (key_ms >= 0 && (timeout < 0 || key_ms < timeout))
			timeout = key_ms;
		if (poll(p, (nfds_t)np, timeout) < 0) {
			if (errno == EINTR)
				continue;
			logmsg("poll: %s", strerror(errno));
			break;
		}
		if (conf.tunnel)
			tunnels_on_poll(&tunnels, p + 1, np - 1);
		if (!(p[0].revents & POLLIN))
			continue;
		cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
		if (cfd < 0)
			continue;
		serve(cfd);
		close(cfd);
	}

	if (conf.tunnel)
		tunnels_shutdown(&tunnels);
	close(lfd);
	unlink(conf.socket);
	for (int i = 0; i < conf.n_lines; i++)
		card_close(lines[i].card);
	curl_global_cleanup();
	return 0;
}
