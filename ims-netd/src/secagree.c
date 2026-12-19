// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 André Valentin <avalentin@marcant.net>
// IMS sec-agree SAs and policies (TS 33.203 7.1), see secagree.h.

#define _GNU_SOURCE

#include <errno.h>
#include <string.h>

#include "secagree.h"
#include "xfrm.h"

#define SPI_MIN 0x1000
#define SPI_MAX 0x0fffffff

struct alg { const char *name, *kernel; };

static const struct alg auths[] = {
	{ "hmac-sha-1-96", "hmac(sha1)" },
	{ "hmac-md5-96", "hmac(md5)" },
	{ NULL, NULL },
};

static const struct alg encs[] = {
	{ "aes-cbc", "cbc(aes)" },
	{ "des-ede3-cbc", "cbc(des3_ede)" },
	{ "null", NULL },           /* xfrm.c: ecb(cipher_null) */
	{ NULL, NULL },
};

static const struct alg *find(const struct alg *t, const char *name)
{
	for (; name && t->name; t++)
		if (!strcmp(t->name, name))
			return t;
	return NULL;
}

int secagree_alg_ok(const char *alg)
{
	return find(auths, alg) != NULL;
}

int secagree_ealg_ok(const char *ealg)
{
	return find(encs, ealg) != NULL;
}

/* one of the four rows: [dir, src, sport, dst, dport, spi] */
struct row {
	enum xfrm_dir_spec dir;
	const union ims_addr *src, *dst;
	uint16_t sport, dport;
	uint32_t spi;
};

static int rows(const struct secagree_set *s, struct row r[4])
{
	r[0] = (struct row){ XDIR_OUT, &s->ue, &s->pc, s->port_uc, s->port_ps, s->spi_ps };
	r[1] = (struct row){ XDIR_IN,  &s->pc, &s->ue, s->port_pc, s->port_us, s->spi_us };
	r[2] = (struct row){ XDIR_OUT, &s->ue, &s->pc, s->port_us, s->port_pc, s->spi_pc };
	r[3] = (struct row){ XDIR_IN,  &s->pc, &s->ue, s->port_ps, s->port_uc, s->spi_uc };
	return 4;
}

static struct xfrm_sel_spec sel_of(const struct secagree_set *s, const struct row *r)
{
	int len = s->family == AF_INET ? 32 : 128;

	return (struct xfrm_sel_spec){
		.family = s->family, .src = *r->src, .dst = *r->dst,
		.src_len = len, .dst_len = len, .sport = r->sport, .dport = r->dport,
	};
}

int secagree_reserve(const struct secagree_nl *nl, struct secagree_set *s, int family,
                     const union ims_addr *ue, const union ims_addr *pc,
                     uint16_t port_uc, uint16_t port_us, uint32_t reqid)
{
	int rc;

	if (s->state != SA_NONE || (family != AF_INET && family != AF_INET6) ||
	    !port_uc || !port_us || port_uc == port_us)
		return -EINVAL;
	memset(s, 0, sizeof(*s));
	s->family = family;
	s->ue = *ue;
	s->pc = *pc;
	s->port_uc = port_uc;
	s->port_us = port_us;
	s->reqid = reqid;
	s->if_id = nl->if_id;
	s->sa_mask = 0;
	s->pol_mask = 0;

	rc = xfrm_alloc_spi(nl->xf_ns, family, pc, ue, SPI_MIN, SPI_MAX, false, &s->spi_uc);
	if (rc)
		return rc;
	rc = xfrm_alloc_spi(nl->xf_ns, family, pc, ue, SPI_MIN, SPI_MAX, false, &s->spi_us);
	if (rc) {
		xfrm_sa_del(nl->xf_ns, family, pc, ue, s->spi_uc);
		return rc;
	}
	s->sa_mask = (1u << 1) | (1u << 3);     /* the two inbound rows */
	s->state = SA_RESERVED;
	return 0;
}

/* TS 33.203 Annex I: the ESP keys from CK and IK */
static size_t auth_key(const char *alg, const uint8_t ik[16], uint8_t out[20])
{
	memcpy(out, ik, 16);
	if (!strcmp(alg, "hmac-sha-1-96")) {
		memset(out + 16, 0, 4);         /* IK_ESP = IK || 32 zero bits */
		return 20;
	}
	return 16;                              /* hmac-md5-96: IK_ESP = IK */
}

static size_t enc_key(const char *ealg, const uint8_t ck[16], uint8_t out[24])
{
	if (!strcmp(ealg, "aes-cbc")) {
		memcpy(out, ck, 16);            /* CK_ESP = CK */
		return 16;
	}
	if (!strcmp(ealg, "des-ede3-cbc")) {
		memcpy(out, ck, 16);            /* CK1 || CK2 || CK1 */
		memcpy(out + 16, ck, 8);
		return 24;
	}
	return 0;
}

/* the policies this set put in, host ones first (no packet is accepted
 * while the line's guard is already gone) */
static void policies_del(const struct secagree_nl *nl, struct secagree_set *s)
{
	struct row r[4];

	rows(s, r);
	for (int i = 0; i < 4; i++) {
		struct xfrm_sel_spec sel = sel_of(s, &r[i]);

		if (s->pol_mask & (1u << (4 + i)))
			xfrm_policy_del(nl->xf_host, XDIR_IN, &sel, s->if_id);
		if (s->pol_mask & (1u << i))
			xfrm_policy_del(nl->xf_ns, r[i].dir, &sel, 0);
	}
	s->pol_mask = 0;
}

static void sas_del(const struct secagree_nl *nl, struct secagree_set *s)
{
	struct row r[4];

	rows(s, r);
	for (int i = 0; i < 4; i++)
		if (r[i].spi && (s->sa_mask & (1u << i)))
			xfrm_sa_del(nl->xf_ns, s->family, r[i].src, r[i].dst, r[i].spi);
	s->sa_mask = 0;
}

static int addr_eq(int family, const union ims_addr *a, const union ims_addr *b)
{
	return family == AF_INET ? !memcmp(&a->v4, &b->v4, sizeof(a->v4))
	                         : !memcmp(&a->v6, &b->v6, sizeof(a->v6));
}

int secagree_conflict(const struct secagree_set *n, const struct secagree_set *o)
{
	if (o->state == SA_NONE || n->family != o->family || !addr_eq(n->family, &n->ue, &o->ue) ||
	    !addr_eq(n->family, &n->pc, &o->pc))
		return 0;
	/* rows 0 and 3 (uc <-> ps) and the cross pairs: a client port of one
	 * set must be no port of the other */
	if (n->port_uc == o->port_uc || n->port_uc == o->port_us || n->port_us == o->port_uc)
		return 1;
	/* rows 1 and 2 (us <-> pc), once both P-CSCF client ports are known */
	if (n->port_pc && o->port_pc && n->port_us == o->port_us && n->port_pc == o->port_pc)
		return 1;
	/* outbound SAs: the P-CSCF's SPIs, keyed by (P-CSCF, SPI) */
	if (n->spi_pc && o->spi_pc && (n->spi_pc == o->spi_pc || n->spi_pc == o->spi_ps ||
	                               n->spi_ps == o->spi_pc || n->spi_ps == o->spi_ps))
		return 1;
	return 0;
}

int secagree_apply(const struct secagree_nl *nl, struct secagree_set *s,
                   const char *alg, const char *ealg,
                   uint32_t spi_pc, uint32_t spi_ps, uint16_t port_pc, uint16_t port_ps,
                   const uint8_t ck[16], const uint8_t ik[16], const char **step)
{
	const struct alg *a = find(auths, alg), *e = find(encs, ealg);
	uint8_t ak[20], ek[24];
	struct xfrm_algo_spec auth, enc;
	struct row r[4];
	int rc = 0;

	*step = "arguments";
	if (s->state != SA_RESERVED)
		return -EALREADY;
	if (!a || !e || !spi_pc || !spi_ps || !port_pc || !port_ps || port_pc == port_ps)
		return -EINVAL;
	s->spi_pc = spi_pc;
	s->spi_ps = spi_ps;
	s->port_pc = port_pc;
	s->port_ps = port_ps;

	auth = (struct xfrm_algo_spec){ .name = a->kernel, .key = ak,
	                                .key_len = auth_key(alg, ik, ak), .trunc_bits = 96 };
	enc = (struct xfrm_algo_spec){ .name = e->kernel, .key = ek, .key_len = enc_key(ealg, ck, ek) };

	rows(s, r);
	for (int i = 0; i < 4 && !rc; i++) {
		struct xfrm_sa_spec sa = {
			.family = s->family, .src = *r[i].src, .dst = *r[i].dst, .spi = r[i].spi,
			.reqid = s->reqid + (uint32_t)i, .auth = auth, .enc = enc,
			.has_sel = true, .sel = sel_of(s, &r[i]), .replay_window = 32,
		};

		if (r[i].dir == XDIR_IN) {
			/* the larval SA reserved for it; created afresh when the
			 * reservation expired meanwhile */
			sa.if_id = s->if_id;
			sa.update = true;
			rc = xfrm_sa_add(nl->xf_ns, &sa);
			if (rc) {
				xfrm_sa_del(nl->xf_ns, s->family, r[i].src, r[i].dst, r[i].spi);
				sa.update = false;
				rc = xfrm_sa_add(nl->xf_ns, &sa);
			}
		} else {
			rc = xfrm_sa_add(nl->xf_ns, &sa);
			if (!rc)
				s->sa_mask |= (uint8_t)(1u << i);
		}
		if (rc)
			*step = r[i].dir == XDIR_IN ? "inbound SA" : "outbound SA";
	}
	explicit_bzero(ak, sizeof(ak));
	explicit_bzero(ek, sizeof(ek));

	for (int i = 0; i < 4 && !rc; i++) {
		struct xfrm_policy_spec p = {
			.dir = r[i].dir, .sel = sel_of(s, &r[i]), .priority = SECAGREE_PRIORITY,
			.tmpl_src = *r[i].src, .tmpl_dst = *r[i].dst, .reqid = s->reqid + (uint32_t)i,
		};

		if (r[i].dir == XDIR_OUT) {
			rc = xfrm_policy_add(nl->xf_ns, &p);
			*step = "outbound policy";
			if (!rc)
				s->pol_mask |= (uint8_t)(1u << i);
		} else {
			/* the guard in the line's netns, then the one the
			 * tunnel's packets meet */
			rc = xfrm_policy_add(nl->xf_ns, &p);
			*step = "inbound policy (line)";
			if (!rc) {
				s->pol_mask |= (uint8_t)(1u << i);
				p.if_id = s->if_id;
				rc = xfrm_policy_add(nl->xf_host, &p);
				*step = "inbound policy (host)";
				if (!rc)
					s->pol_mask |= (uint8_t)(1u << (4 + i));
			}
		}
	}
	if (rc) {
		/* only what this set put in: a clash (EEXIST) is another
		 * set's piece and stays */
		policies_del(nl, s);
		sas_del(nl, s);
		memset(s, 0, sizeof(*s));
		return rc;
	}
	*step = NULL;
	s->state = SA_ACTIVE;
	return 0;
}

void secagree_clear(const struct secagree_nl *nl, struct secagree_set *s)
{
	if (s->state != SA_NONE) {
		policies_del(nl, s);
		sas_del(nl, s);
	}
	memset(s, 0, sizeof(*s));
}
