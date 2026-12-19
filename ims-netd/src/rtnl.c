// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 André Valentin <avalentin@marcant.net>

#define _GNU_SOURCE

#include <errno.h>
#include <string.h>

#include <arpa/inet.h>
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
