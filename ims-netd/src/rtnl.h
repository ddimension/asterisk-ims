/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 André Valentin <avalentin@marcant.net> */
/*
 * rtnetlink: what a line's network needs. fd is a NETLINK_ROUTE socket
 * opened in the netns the request is meant for (netns_socket). Returns 0, an
 * ifindex, or -errno.
 */
#ifndef IMS_RTNL_H
#define IMS_RTNL_H

#include <stdbool.h>
#include <stdint.h>

#include <netinet/in.h>

union ims_addr {
	struct in_addr v4;
	struct in6_addr v6;
};

/* parse an IPv4/IPv6 string; returns AF_INET, AF_INET6 or -EINVAL */
int ims_addr_parse(const char *s, union ims_addr *out);

/* ifindex of a link by name in fd's netns */
int rtnl_link_index(int fd, const char *name);

/* an XFRM interface (kind "xfrm") with this if_id; link_ifindex 0 = none */
int rtnl_xfrm_add(int fd, const char *name, uint32_t if_id, int link_ifindex);

/* a veth pair (tests: the stand-in ePDG and P-CSCF) */
int rtnl_veth_add(int fd, const char *name, const char *peer);

/* move a link into the netns of nsfd */
int rtnl_link_set_netns(int fd, int ifindex, int nsfd);

/* up/down, and the MTU when mtu > 0 */
int rtnl_link_set(int fd, int ifindex, bool up, unsigned int mtu);

int rtnl_link_del(int fd, int ifindex);

/* an address; IFA_F_NODAD for IPv6 (the ePDG gives a /128 nobody else has) */
int rtnl_addr_add(int fd, int ifindex, int family, const union ims_addr *a, int prefixlen);
int rtnl_addr_del(int fd, int ifindex, int family, const union ims_addr *a, int prefixlen);

/*
 * a route: dst/prefixlen (prefixlen 0 = default), over gw when given, out of
 * ifindex; table 0 = main. Without gw it is a link route.
 */
int rtnl_route_add(int fd, int family, const union ims_addr *dst, int prefixlen,
                   const union ims_addr *gw, int ifindex, uint32_t table);

/* remove what router advertisements left on the link: SLAAC addresses and
 * RTPROT_RA routes (IPv6); returns how many went, or -errno */
int rtnl_flush_ra6(int fd, int ifindex);

#endif
