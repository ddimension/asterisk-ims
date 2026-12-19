// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 André Valentin <avalentin@marcant.net>
/*
 * rtnl_flush_ra6 against the real kernel (`unshare -rn`, exit 77 = skipped):
 * SLAAC-like addresses (more than one pass), RA routes and RA prefix routes
 * go; the static /128, the link-local and other routes stay.
 */
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <linux/netlink.h>

#include "nl.h"
#include "rtnl.h"

static int fails;

static void
check(int ok, const char *what)
{
	printf("%s %s\n", ok ? "ok" : "FAIL", what);
	if (!ok)
		fails++;
}

static int
sh(const char *cmd)
{
	return system(cmd);
}

static int
has(const char *cmd)
{
	char c[512];

	snprintf(c, sizeof(c), "%s | grep -q .", cmd);
	return sh(c) == 0;
}

int
main(void)
{
	int fd = nl_open(NETLINK_ROUTE), idx, rc;

	if (fd < 0 || rtnl_veth_add(fd, "ra0", "ra1")) {
		printf("skip: no netns / veth\n");
		return 77;
	}
	if (sh("ip link set lo up && ip link set ra0 up && ip link set ra1 up && "
	       "ip -6 addr add 2001:db8:1::1/128 dev ra0 nodad && "
	       "ip -6 addr add 2001:db8:2::1234/64 dev ra0 nodad valid_lft 3600 preferred_lft 3600 && "
	       "ip -6 route add 2001:db8:3::/64 dev ra0 proto ra && "
	       "ip -6 route add 2001:db8:4::/64 dev ra0 proto static && "
	       "ip -6 route add 2001:db8:5::/64 dev ra0 proto kernel expires 3600 && "
	       "ip -6 route add 2001:db8:6::/64 dev ra0 proto kernel && "
	       "for i in $(seq 1 20); do ip -6 addr add 2001:db8:7::$i/64 dev ra0 nodad "
	       "valid_lft 3600 preferred_lft 3600 || exit 1; done")) {
		printf("skip: ip setup failed\n");
		return 77;
	}
	idx = rtnl_link_index(fd, "ra0");
	rc = rtnl_flush_ra6(fd, idx);
	check(rc >= 23, "all leftovers removed (more than one pass)");
	check(!has("ip -6 addr show dev ra0 | grep 2001:db8:2::1234"), "SLAAC-like address gone");
	check(has("ip -6 addr show dev ra0 | grep 2001:db8:1::1/128"), "static /128 kept");
	check(has("ip -6 addr show dev ra0 | grep 'scope link'"), "link-local kept");
	check(!has("ip -6 route show dev ra0 | grep 2001:db8:3::"), "RA route gone");
	check(has("ip -6 route show dev ra0 | grep 2001:db8:4::"), "static route kept");
	check(!has("ip -6 route show dev ra0 | grep 2001:db8:5::"), "expiring kernel prefix route gone");
	check(has("ip -6 route show dev ra0 | grep 2001:db8:6::"), "other kernel route kept");
	check(!has("ip -6 route show dev ra0 | grep -E '2001:db8:(2|7)::'"), "prefix routes of the addresses gone");
	check(!has("ip -6 addr show dev ra0 | grep 2001:db8:7::"), "all 20 dynamic addresses gone");
	check(has("ip -6 route show dev ra0 | grep fe80::/64"), "link-local route kept");
	check(rtnl_flush_ra6(fd, idx) == 0, "second run finds nothing");
	return fails ? 1 : 0;
}
