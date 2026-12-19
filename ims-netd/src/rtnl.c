// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 André Valentin <avalentin@marcant.net>

#define _GNU_SOURCE

#include <errno.h>
#include <string.h>

#include <sys/socket.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <net/if.h>
#include <linux/if_addr.h>
#include <linux/if_link.h>
#include <linux/rtnetlink.h>
#include <linux/veth.h>

#include "nl.h"
#include "rtnl.h"

int
ims_addr_parse(const char *s, union ims_addr *out)
{
	memset(out, 0, sizeof(*out));

	if (!s)
		return -EINVAL;
	if (inet_pton(AF_INET, s, &out->v4) == 1)
		return AF_INET;
	if (inet_pton(AF_INET6, s, &out->v6) == 1)
		return AF_INET6;

	return -EINVAL;
}

static size_t
addr_len(int family)
{
	return family == AF_INET ? sizeof(struct in_addr) : sizeof(struct in6_addr);
}

int
rtnl_link_index(int fd, const char *name)
{
	struct nl_msg m;
	struct ifinfomsg *ifi, reply;
	int rc;

	if (!name || strlen(name) >= IFNAMSIZ)
		return -EINVAL;

	nl_begin(&m, RTM_GETLINK, 0, sizeof(*ifi));
	rc = nl_put_str(&m, IFLA_IFNAME, name);
	if (rc)
		return rc;

	rc = nl_talk(fd, &m, RTM_NEWLINK, &reply, sizeof(reply));
	return rc ? rc : reply.ifi_index;
}

/* RTM_NEWLINK for a new link of kind; the nests stay open for the caller */
static int
link_new(struct nl_msg *m, const char *name, const char *kind,
         struct nlattr **info, struct nlattr **data)
{
	struct ifinfomsg *ifi;

	if (!name || strlen(name) >= IFNAMSIZ)
		return -EINVAL;

	ifi = nl_begin(m, RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, sizeof(*ifi));
	ifi->ifi_family = AF_UNSPEC;

	if (nl_put_str(m, IFLA_IFNAME, name))
		return -EMSGSIZE;

	*info = nl_nest_begin(m, IFLA_LINKINFO);
	if (!*info || nl_put_str(m, IFLA_INFO_KIND, kind))
		return -EMSGSIZE;

	*data = nl_nest_begin(m, IFLA_INFO_DATA);
	return *data ? 0 : -EMSGSIZE;
}

int
rtnl_xfrm_add(int fd, const char *name, uint32_t if_id, int link_ifindex)
{
	struct nl_msg m;
	struct nlattr *info, *data;
	int rc;

	if (!if_id)
		return -EINVAL; /* if_id 0 would match every policy without one */

	rc = link_new(&m, name, "xfrm", &info, &data);
	if (rc)
		return rc;

	if (nl_put_u32(&m, IFLA_XFRM_IF_ID, if_id))
		return -EMSGSIZE;
	if (link_ifindex && nl_put_u32(&m, IFLA_XFRM_LINK, (uint32_t)link_ifindex))
		return -EMSGSIZE;

	nl_nest_end(&m, data);
	nl_nest_end(&m, info);

	return nl_talk(fd, &m, 0, NULL, 0);
}

int
rtnl_veth_add(int fd, const char *name, const char *peer)
{
	struct nl_msg m;
	struct nlattr *info, *data, *p;
	struct ifinfomsg *pifi;
	int rc;

	if (!peer || strlen(peer) >= IFNAMSIZ)
		return -EINVAL;

	rc = link_new(&m, name, "veth", &info, &data);
	if (rc)
		return rc;

	/* VETH_INFO_PEER: an ifinfomsg of the peer, then its attributes */
	p = nl_nest_begin(&m, VETH_INFO_PEER);
	pifi = p ? nl_append(&m, NULL, sizeof(*pifi)) : NULL;
	if (!pifi)
		return -EMSGSIZE;
	pifi->ifi_family = AF_UNSPEC;
	if (nl_put_str(&m, IFLA_IFNAME, peer))
		return -EMSGSIZE;

	nl_nest_end(&m, p);
	nl_nest_end(&m, data);
	nl_nest_end(&m, info);

	return nl_talk(fd, &m, 0, NULL, 0);
}

int
rtnl_link_set_netns(int fd, int ifindex, int nsfd)
{
	struct nl_msg m;
	struct ifinfomsg *ifi = nl_begin(&m, RTM_NEWLINK, 0, sizeof(*ifi));

	ifi->ifi_family = AF_UNSPEC;
	ifi->ifi_index = ifindex;
	if (nl_put_u32(&m, IFLA_NET_NS_FD, (uint32_t)nsfd))
		return -EMSGSIZE;

	return nl_talk(fd, &m, 0, NULL, 0);
}

int
rtnl_link_set(int fd, int ifindex, bool up, unsigned int mtu)
{
	struct nl_msg m;
	struct ifinfomsg *ifi = nl_begin(&m, RTM_NEWLINK, 0, sizeof(*ifi));

	ifi->ifi_family = AF_UNSPEC;
	ifi->ifi_index = ifindex;
	ifi->ifi_change = IFF_UP;
	ifi->ifi_flags = up ? IFF_UP : 0;
	if (mtu && nl_put_u32(&m, IFLA_MTU, mtu))
		return -EMSGSIZE;

	return nl_talk(fd, &m, 0, NULL, 0);
}

int
rtnl_link_del(int fd, int ifindex)
{
	struct nl_msg m;
	struct ifinfomsg *ifi = nl_begin(&m, RTM_DELLINK, 0, sizeof(*ifi));

	ifi->ifi_family = AF_UNSPEC;
	ifi->ifi_index = ifindex;

	return nl_talk(fd, &m, 0, NULL, 0);
}

static int
addr_msg(int fd, uint16_t type, uint16_t flags, int ifindex, int family,
         const union ims_addr *a, int prefixlen)
{
	struct nl_msg m;
	struct ifaddrmsg *ifa;
	size_t len = addr_len(family);

	if ((family != AF_INET && family != AF_INET6) || prefixlen < 0 ||
	    prefixlen > (int)len * 8)
		return -EINVAL;

	ifa = nl_begin(&m, type, flags, sizeof(*ifa));
	ifa->ifa_family = family;
	ifa->ifa_prefixlen = prefixlen;
	ifa->ifa_index = ifindex;
	ifa->ifa_scope = RT_SCOPE_UNIVERSE;
	if (family == AF_INET6 && type == RTM_NEWADDR)
		ifa->ifa_flags = IFA_F_NODAD;

	if (!nl_put(&m, IFA_LOCAL, a, len) || !nl_put(&m, IFA_ADDRESS, a, len))
		return -EMSGSIZE;

	return nl_talk(fd, &m, 0, NULL, 0);
}

int
rtnl_addr_add(int fd, int ifindex, int family, const union ims_addr *a, int prefixlen)
{
	return addr_msg(fd, RTM_NEWADDR, NLM_F_CREATE | NLM_F_REPLACE, ifindex, family, a, prefixlen);
}

int
rtnl_addr_del(int fd, int ifindex, int family, const union ims_addr *a, int prefixlen)
{
	return addr_msg(fd, RTM_DELADDR, 0, ifindex, family, a, prefixlen);
}

int
rtnl_route_add(int fd, int family, const union ims_addr *dst, int prefixlen,
               const union ims_addr *gw, int ifindex, uint32_t table)
{
	struct nl_msg m;
	struct rtmsg *rt;
	size_t len = addr_len(family);

	if ((family != AF_INET && family != AF_INET6) || prefixlen < 0 ||
	    prefixlen > (int)len * 8)
		return -EINVAL;

	rt = nl_begin(&m, RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE, sizeof(*rt));
	rt->rtm_family = family;
	rt->rtm_dst_len = prefixlen;
	rt->rtm_table = table && table < 256 ? table : (table ? RT_TABLE_UNSPEC : RT_TABLE_MAIN);
	rt->rtm_protocol = RTPROT_STATIC;
	rt->rtm_scope = gw ? RT_SCOPE_UNIVERSE : RT_SCOPE_LINK;
	rt->rtm_type = RTN_UNICAST;

	if (prefixlen && !nl_put(&m, RTA_DST, dst, len))
		return -EMSGSIZE;
	if (gw && !nl_put(&m, RTA_GATEWAY, gw, len))
		return -EMSGSIZE;
	if (ifindex && nl_put_u32(&m, RTA_OIF, (uint32_t)ifindex))
		return -EMSGSIZE;
	if (table >= 256 && nl_put_u32(&m, RTA_TABLE, table))
		return -EMSGSIZE;

	return nl_talk(fd, &m, 0, NULL, 0);
}

/*
 * What router advertisements left on an IPv6 link: SLAAC addresses (global,
 * not IFA_F_PERMANENT) and routes of protocol RTPROT_RA. A dump first, then
 * each found message sent back as its delete.
 */
enum { RA_MAX = 16, RA_MSG = 512 };

struct ra_found {
	int n;
	bool full;
	/* the prefixes of the addresses removed: their on-link routes go too */
	int np;
	struct { struct in6_addr a; int plen; } pfx[RA_MAX];
	struct {
		struct nlmsghdr h;
		char body[RA_MSG];
	} __attribute__((aligned(NLMSG_ALIGNTO))) msg[RA_MAX];
};

static bool
ra_addr(struct nlmsghdr *r, int ifindex)
{
	struct ifaddrmsg *ifa = NLMSG_DATA(r);
	uint32_t flags;
	struct rtattr *rta;
	int len;

	if (r->nlmsg_type != RTM_NEWADDR || r->nlmsg_len < NLMSG_LENGTH(sizeof(*ifa)))
		return false;
	if (ifa->ifa_family != AF_INET6 || (int)ifa->ifa_index != ifindex ||
	    ifa->ifa_scope != RT_SCOPE_UNIVERSE)
		return false;
	flags = ifa->ifa_flags;
	len = IFA_PAYLOAD(r);
	for (rta = IFA_RTA(ifa); RTA_OK(rta, len); rta = RTA_NEXT(rta, len))
		if (rta->rta_type == IFA_FLAGS && RTA_PAYLOAD(rta) >= sizeof(uint32_t))
			memcpy(&flags, RTA_DATA(rta), sizeof(flags));
	return !(flags & IFA_F_PERMANENT);
}

static bool
same_prefix(const struct in6_addr *a, const struct in6_addr *b, int plen)
{
	int bytes = plen / 8, bits = plen % 8;

	if (memcmp(a, b, bytes))
		return false;
	return !bits || !((a->s6_addr[bytes] ^ b->s6_addr[bytes]) & (0xff00 >> bits));
}

/* RTPROT_RA (default and RIO routes); and the on-link prefix of an RA's PIO,
 * which the kernel adds as RTPROT_KERNEL: with an expiry, or the prefix of a
 * SLAAC address removed before */
static bool
ra_route(struct nlmsghdr *r, int ifindex, const struct ra_found *f)
{
	struct rtmsg *rt = NLMSG_DATA(r);
	struct rtattr *rta;
	struct in6_addr dst = { 0 };
	int len, oif = 0;
	bool expires = false;

	if (r->nlmsg_type != RTM_NEWROUTE || r->nlmsg_len < NLMSG_LENGTH(sizeof(*rt)))
		return false;
	if (rt->rtm_family != AF_INET6 || rt->rtm_type != RTN_UNICAST)
		return false;
	if (rt->rtm_protocol != RTPROT_RA && rt->rtm_protocol != RTPROT_KERNEL)
		return false;
	len = RTM_PAYLOAD(r);
	for (rta = RTM_RTA(rt); RTA_OK(rta, len); rta = RTA_NEXT(rta, len)) {
		if (rta->rta_type == RTA_OIF && RTA_PAYLOAD(rta) >= sizeof(uint32_t))
			memcpy(&oif, RTA_DATA(rta), sizeof(oif));
		else if (rta->rta_type == RTA_DST && RTA_PAYLOAD(rta) >= sizeof(dst))
			memcpy(&dst, RTA_DATA(rta), sizeof(dst));
		/* a dump gives the expiry in the cache info, not as RTA_EXPIRES */
		else if (rta->rta_type == RTA_CACHEINFO &&
		         RTA_PAYLOAD(rta) >= sizeof(struct rta_cacheinfo))
			expires = ((struct rta_cacheinfo *)RTA_DATA(rta))->rta_expires != 0;
	}
	if (oif != ifindex)
		return false;
	if (rt->rtm_protocol == RTPROT_RA)
		return true;
	/* kernel routes: never the link-local /64 nor a host route */
	if (rt->rtm_dst_len == 0 || rt->rtm_dst_len >= 128 || IN6_IS_ADDR_LINKLOCAL(&dst) ||
	    IN6_IS_ADDR_MULTICAST(&dst))
		return false;
	if (expires)
		return true;
	for (int i = 0; i < f->np; i++)
		if (f->pfx[i].plen == rt->rtm_dst_len && same_prefix(&f->pfx[i].a, &dst, f->pfx[i].plen))
			return true;
	return false;
}

/* remember an address's prefix (IFA_ADDRESS / ifa_prefixlen) */
static void
note_prefix(struct nlmsghdr *r, struct ra_found *f)
{
	struct ifaddrmsg *ifa = NLMSG_DATA(r);
	struct rtattr *rta;
	int len = IFA_PAYLOAD(r);

	if (f->np >= RA_MAX || ifa->ifa_prefixlen >= 128)
		return;
	for (rta = IFA_RTA(ifa); RTA_OK(rta, len); rta = RTA_NEXT(rta, len))
		if ((rta->rta_type == IFA_ADDRESS || rta->rta_type == IFA_LOCAL) &&
		    RTA_PAYLOAD(rta) >= sizeof(struct in6_addr)) {
			memcpy(&f->pfx[f->np].a, RTA_DATA(rta), sizeof(struct in6_addr));
			f->pfx[f->np++].plen = ifa->ifa_prefixlen;
			return;
		}
}

static int
ra_dump(int fd, uint16_t type, int ifindex, struct ra_found *f)
{
	char buf[NL_BUFSIZE * 4] __attribute__((aligned(NLMSG_ALIGNTO)));
	struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
	struct nl_msg m;
	/* a new seq per dump: what an aborted dump left queued on the socket,
	 * its NLMSG_DONE included, is skipped below by the seq check */
	static uint32_t dumps;
	uint32_t seq = 0x7a000000u | (++dumps & 0xffffffu);
	int done = 0;

	if (type == RTM_GETADDR) {
		struct ifaddrmsg *ifa = nl_begin(&m, type, NLM_F_REQUEST | NLM_F_DUMP, sizeof(*ifa));

		ifa->ifa_family = AF_INET6;
	} else {
		struct rtmsg *rt = nl_begin(&m, type, NLM_F_REQUEST | NLM_F_DUMP, sizeof(*rt));

		rt->rtm_family = AF_INET6;
	}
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
			bool hit;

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
			hit = type == RTM_GETADDR ? ra_addr(r, ifindex) : ra_route(r, ifindex, f);
			if (!hit)
				continue;
			if (f->n >= RA_MAX || r->nlmsg_len > sizeof(f->msg[0])) {
				/* the rest in the next pass; an oversized one never fits */
				if (r->nlmsg_len > sizeof(f->msg[0]))
					return -EMSGSIZE;
				f->full = true;
				continue;
			}
			memcpy(&f->msg[f->n++], r, r->nlmsg_len);
			if (type == RTM_GETADDR)
				note_prefix(r, f);
		}
	}
	return 0;
}

int
rtnl_flush_ra6(int fd, int ifindex)
{
	static const uint16_t dump[2] = { RTM_GETADDR, RTM_GETROUTE };
	static struct ra_found f;
	int rc = 0, gone = 0;

	f.np = 0;
	/* a pass per dump while it filled up: at most 8 x RA_MAX of each */
	for (int d = 0, pass = 0; d < 2; pass++) {
		int r;

		f.n = 0;
		f.full = false;
		r = ra_dump(fd, dump[d], ifindex, &f);
		if (r)
			return r;
		for (int i = 0; i < f.n; i++) {
			struct nl_msg m;
			struct nlmsghdr *h = &f.msg[i].h;

			memset(m.buf, 0, sizeof(m.buf));
			memcpy(m.buf, h, h->nlmsg_len);
			m.nlh = (struct nlmsghdr *)m.buf;
			m.nlh->nlmsg_type = dump[d] == RTM_GETADDR ? RTM_DELADDR : RTM_DELROUTE;
			m.nlh->nlmsg_flags = 0;
			r = nl_talk(fd, &m, 0, NULL, 0);
			if (!r)
				gone++;
			else if (r != -ENOENT && r != -EADDRNOTAVAIL && r != -ESRCH && !rc)
				rc = r;
		}
		if (f.full && pass >= 7)
			return rc ? rc : -E2BIG;
		if (!f.full || rc) {
			d++;
			pass = -1;
		}
	}
	return rc ? rc : gone;
}
