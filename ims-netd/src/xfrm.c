// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 André Valentin <avalentin@marcant.net>
// Ported from wwand io/src/wwand-xfrm.c (the ucode binding removed, tunnel
// mode added for the test stand-ins of the ePDG).

#define _GNU_SOURCE

#include <errno.h>
#include <string.h>

#include <arpa/inet.h>
#include <sys/socket.h>
#include <linux/rtnetlink.h>
#include <linux/xfrm.h>

#include "nl.h"
#include "xfrm.h"

static int
family_ok(int f)
{
	return f == AF_INET || f == AF_INET6;
}

static void
to_xaddr(int family, const union ims_addr *a, xfrm_address_t *x)
{
	memset(x, 0, sizeof(*x));
	if (!a)
		return;
	if (family == AF_INET)
		memcpy(&x->a4, &a->v4, sizeof(a->v4));
	else
		memcpy(x->a6, &a->v6, sizeof(a->v6));
}

static int
to_sel(const struct xfrm_sel_spec *s, struct xfrm_selector *sel)
{
	int max = s->family == AF_INET ? 32 : 128;

	memset(sel, 0, sizeof(*sel));
	if (!family_ok(s->family) || s->src_len < 0 || s->src_len > max ||
	    s->dst_len < 0 || s->dst_len > max)
		return -EINVAL;

	to_xaddr(s->family, &s->src, &sel->saddr);
	to_xaddr(s->family, &s->dst, &sel->daddr);
	sel->family = s->family;
	sel->prefixlen_s = s->src_len;
	sel->prefixlen_d = s->dst_len;
	sel->proto = s->proto;
	/* ports without a proto: the kernel matches them for any protocol, which
	 * sec-agree needs (one SA pair carries a port pair's UDP and TCP alike,
	 * TS 33.203 7.1) */
	if (s->sport) {
		sel->sport = htons(s->sport);
		sel->sport_mask = 0xffff;
	}
	if (s->dport) {
		sel->dport = htons(s->dport);
		sel->dport_mask = 0xffff;
	}
	sel->ifindex = s->ifindex;

	return 0;
}

static void
lifetime_inf(struct xfrm_lifetime_cfg *lft)
{
	lft->soft_byte_limit = lft->hard_byte_limit = XFRM_INF;
	lft->soft_packet_limit = lft->hard_packet_limit = XFRM_INF;
}

static int
put_if_id(struct nl_msg *m, uint32_t if_id)
{
	return if_id ? nl_put_u32(m, XFRMA_IF_ID, if_id) : 0;
}

int
xfrm_alloc_spi(int fd, int family, const union ims_addr *src, const union ims_addr *dst,
               uint32_t min, uint32_t max, bool tunnel, uint32_t *spi)
{
	struct nl_msg m;
	struct xfrm_userspi_info *u;
	struct xfrm_usersa_info reply;
	int rc;

	if (!family_ok(family))
		return -EINVAL;
	if (!min)
		min = 0x100;
	if (!max)
		max = 0x0fffffff;
	if (min < 0x100 || min > max)
		return -EINVAL; /* SPIs below 256 are reserved */

	u = nl_begin(&m, XFRM_MSG_ALLOCSPI, 0, sizeof(*u));
	to_xaddr(family, src, &u->info.saddr);
	to_xaddr(family, dst, &u->info.id.daddr);
	u->info.family = family;
	u->info.id.proto = IPPROTO_ESP;
	u->info.mode = tunnel ? XFRM_MODE_TUNNEL : XFRM_MODE_TRANSPORT;
	u->min = min;
	u->max = max;

	rc = nl_talk(fd, &m, XFRM_MSG_NEWSA, &reply, sizeof(reply));
	if (!rc)
		*spi = ntohl(reply.id.spi);
	return rc;
}

static int
put_auth(struct nl_msg *m, const struct xfrm_algo_spec *a)
{
	struct xfrm_algo_auth *x;

	if (!a->name || strlen(a->name) >= sizeof(x->alg_name) || !a->key || !a->key_len)
		return -EINVAL;

	x = nl_put(m, XFRMA_ALG_AUTH_TRUNC, NULL, sizeof(*x) + a->key_len);
	if (!x)
		return -EMSGSIZE;

	strcpy(x->alg_name, a->name);
	x->alg_key_len = a->key_len * 8;
	x->alg_trunc_len = a->trunc_bits ? a->trunc_bits : 96;
	memcpy(x->alg_key, a->key, a->key_len);

	return 0;
}

static int
put_enc(struct nl_msg *m, const struct xfrm_algo_spec *a)
{
	const char *name = a->name ? a->name : "ecb(cipher_null)";
	size_t klen = a->name ? a->key_len : 0;
	struct xfrm_algo *x;

	if (strlen(name) >= sizeof(x->alg_name) || (klen && !a->key))
		return -EINVAL;

	x = nl_put(m, XFRMA_ALG_CRYPT, NULL, sizeof(*x) + klen);
	if (!x)
		return -EMSGSIZE;

	strcpy(x->alg_name, name);
	x->alg_key_len = klen * 8;
	if (klen)
		memcpy(x->alg_key, a->key, klen);

	return 0;
}

int
xfrm_sa_add(int fd, const struct xfrm_sa_spec *s)
{
	struct nl_msg m;
	struct xfrm_usersa_info *sa;
	int rc;

	if (!family_ok(s->family) || s->spi < 0x100)
		return -EINVAL;

	sa = nl_begin(&m, s->update ? XFRM_MSG_UPDSA : XFRM_MSG_NEWSA, 0, sizeof(*sa));
	to_xaddr(s->family, &s->src, &sa->saddr);
	to_xaddr(s->family, &s->dst, &sa->id.daddr);

	if (s->has_sel) {
		if (s->sel.family != s->family)
			return -EINVAL;
		rc = to_sel(&s->sel, &sa->sel);
		if (rc)
			return rc;
	}

	sa->id.spi = htonl(s->spi);
	sa->id.proto = IPPROTO_ESP;
	sa->family = s->family;
	sa->mode = s->tunnel ? XFRM_MODE_TUNNEL : XFRM_MODE_TRANSPORT;
	sa->reqid = s->reqid;
	sa->replay_window = s->replay_window;
	lifetime_inf(&sa->lft);

	/* the request carries the integrity and cipher keys (from the USIM's
	 * IK/CK): wiped on every way out */
	rc = put_auth(&m, &s->auth);
	if (!rc)
		rc = put_enc(&m, &s->enc);
	if (!rc)
		rc = put_if_id(&m, s->if_id);
	if (!rc)
		rc = nl_talk(fd, &m, 0, NULL, 0);

	nl_wipe(&m);
	return rc;
}

int
xfrm_sa_del(int fd, int family, const union ims_addr *src, const union ims_addr *dst, uint32_t spi)
{
	struct nl_msg m;
	struct xfrm_usersa_id *id;
	xfrm_address_t saddr;

	if (!family_ok(family))
		return -EINVAL;

	id = nl_begin(&m, XFRM_MSG_DELSA, 0, sizeof(*id));
	to_xaddr(family, dst, &id->daddr);
	id->spi = htonl(spi);
	id->family = family;
	id->proto = IPPROTO_ESP;

	if (src) {
		to_xaddr(family, src, &saddr);
		if (!nl_put(&m, XFRMA_SRCADDR, &saddr, sizeof(saddr)))
			return -EMSGSIZE;
	}

	return nl_talk(fd, &m, 0, NULL, 0);
}

static uint8_t
kdir(enum xfrm_dir_spec d)
{
	return d == XDIR_IN ? XFRM_POLICY_IN : d == XDIR_OUT ? XFRM_POLICY_OUT : XFRM_POLICY_FWD;
}

int
xfrm_policy_add(int fd, const struct xfrm_policy_spec *p)
{
	struct nl_msg m;
	struct xfrm_userpolicy_info *pol;
	struct xfrm_user_tmpl *t;
	int rc;

	pol = nl_begin(&m, p->update ? XFRM_MSG_UPDPOLICY : XFRM_MSG_NEWPOLICY, 0, sizeof(*pol));
	rc = to_sel(&p->sel, &pol->sel);
	if (rc)
		return rc;

	pol->dir = kdir(p->dir);
	pol->priority = p->priority;
	pol->action = XFRM_POLICY_ALLOW;
	pol->share = XFRM_SHARE_ANY;
	lifetime_inf(&pol->lft);

	t = nl_put(&m, XFRMA_TMPL, NULL, sizeof(*t));
	if (!t)
		return -EMSGSIZE;

	/* transport mode: the template's addresses may stay zero (any) */
	to_xaddr(p->sel.family, &p->tmpl_src, &t->saddr);
	to_xaddr(p->sel.family, &p->tmpl_dst, &t->id.daddr);
	t->id.proto = IPPROTO_ESP;
	t->family = p->sel.family;
	t->mode = p->tunnel ? XFRM_MODE_TUNNEL : XFRM_MODE_TRANSPORT;
	t->share = XFRM_SHARE_ANY;
	t->optional = p->optional;
	t->aalgos = t->ealgos = t->calgos = ~0U;
	t->reqid = p->reqid;

	rc = put_if_id(&m, p->if_id);
	return rc ? rc : nl_talk(fd, &m, 0, NULL, 0);
}

int
xfrm_policy_del(int fd, enum xfrm_dir_spec dir, const struct xfrm_sel_spec *sel, uint32_t if_id)
{
	struct nl_msg m;
	struct xfrm_userpolicy_id *id;
	int rc;

	id = nl_begin(&m, XFRM_MSG_DELPOLICY, 0, sizeof(*id));
	rc = to_sel(sel, &id->sel);
	if (rc)
		return rc;
	id->dir = kdir(dir);

	rc = put_if_id(&m, if_id);
	return rc ? rc : nl_talk(fd, &m, 0, NULL, 0);
}

int
xfrm_flush(int fd)
{
	struct nl_msg m;
	struct xfrm_usersa_flush *f;
	int rc;

	f = nl_begin(&m, XFRM_MSG_FLUSHSA, 0, sizeof(*f));
	f->proto = IPPROTO_ESP;
	rc = nl_talk(fd, &m, 0, NULL, 0);
	/* the policies as well when the SAs failed: the first error counts */
	nl_begin(&m, XFRM_MSG_FLUSHPOLICY, 0, 0);
	{
		int rp = nl_talk(fd, &m, 0, NULL, 0);

		return rc ? rc : rp;
	}
}

/* one policy of a dump: ours when it carries if_id, our priority and one
 * transport-mode template (charon's tunnel policies use tunnel mode) */
static int
policy_is_ours(struct nlmsghdr *r, uint32_t if_id, uint32_t priority)
{
	struct xfrm_userpolicy_info *pi = NLMSG_DATA(r);
	int len = (int)r->nlmsg_len - (int)NLMSG_LENGTH(sizeof(*pi));
	struct rtattr *a = (struct rtattr *)((char *)pi + NLMSG_ALIGN(sizeof(*pi)));
	uint32_t id = 0;
	int transport = 0, tunnel = 0;

	if (len < 0 || pi->priority != priority)
		return 0;
	for (; RTA_OK(a, len); a = RTA_NEXT(a, len)) {
		if (a->rta_type == XFRMA_IF_ID && RTA_PAYLOAD(a) >= sizeof(uint32_t)) {
			memcpy(&id, RTA_DATA(a), sizeof(id));
		} else if (a->rta_type == XFRMA_TMPL) {
			struct xfrm_user_tmpl *t = RTA_DATA(a);
			size_t n = RTA_PAYLOAD(a) / sizeof(*t);

			for (size_t i = 0; i < n; i++) {
				if (t[i].mode == XFRM_MODE_TRANSPORT)
					transport++;
				else
					tunnel++;
			}
		}
	}
	return id == if_id && transport && !tunnel;
}

int
xfrm_policy_flush_ours(int fd, uint32_t if_id, uint32_t priority)
{
	enum { MAX = 64 };
	struct { struct xfrm_selector sel; uint8_t dir; } found[MAX];
	char buf[NL_BUFSIZE * 4] __attribute__((aligned(NLMSG_ALIGNTO)));
	struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
	struct nl_msg m;
	int nfound = 0, done = 0, rc = 0;
	uint32_t seq = 0x5ec0000u + if_id;

	nl_begin(&m, XFRM_MSG_GETPOLICY, NLM_F_REQUEST | NLM_F_DUMP, 0);
	m.nlh->nlmsg_seq = seq;
	if (sendto(fd, m.nlh, m.nlh->nlmsg_len, 0, (struct sockaddr *)&sa, sizeof(sa)) < 0)
		return -errno;
	while (!done) {
		ssize_t n;
		struct nlmsghdr *r;

		do {
			n = recv(fd, buf, sizeof(buf), 0);
		} while (n < 0 && errno == EINTR);
		if (n < 0)
			return errno == EAGAIN ? -ETIMEDOUT : -errno;
		for (r = (struct nlmsghdr *)buf; n > 0 && NLMSG_OK(r, (size_t)n); r = NLMSG_NEXT(r, n)) {
			if (r->nlmsg_seq != seq)
				continue;
			if (r->nlmsg_type == NLMSG_DONE) {
				done = 1;
				break;
			}
			if (r->nlmsg_type == NLMSG_ERROR) {
				struct nlmsgerr *e = NLMSG_DATA(r);

				return r->nlmsg_len >= NLMSG_LENGTH(sizeof(*e)) ? e->error : -EPROTO;
			}
			if (r->nlmsg_type != XFRM_MSG_NEWPOLICY ||
			    r->nlmsg_len < NLMSG_LENGTH(sizeof(struct xfrm_userpolicy_info)))
				continue;
			if (policy_is_ours(r, if_id, priority) && nfound < MAX) {
				struct xfrm_userpolicy_info *pi = NLMSG_DATA(r);

				found[nfound].sel = pi->sel;
				found[nfound].dir = pi->dir;
				nfound++;
			}
		}
	}
	for (int i = 0; i < nfound; i++) {
		struct xfrm_userpolicy_id *id = nl_begin(&m, XFRM_MSG_DELPOLICY, 0, sizeof(*id));
		int r;

		id->sel = found[i].sel;
		id->dir = found[i].dir;
		r = put_if_id(&m, if_id);
		if (!r)
			r = nl_talk(fd, &m, 0, NULL, 0);
		if (r && r != -ENOENT && !rc)
			rc = r;
	}
	return rc ? rc : nfound;
}
