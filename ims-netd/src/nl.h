/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 André Valentin <avalentin@marcant.net> */
/*
 * Netlink message building and one request/answer exchange, shared by the
 * rtnetlink and NETLINK_XFRM code. Every function returns 0 or -errno.
 *
 * A socket belongs to the netns it was opened in, so the callers open one per
 * netns (netns_socket) and pass it in.
 */
#ifndef IMS_NL_H
#define IMS_NL_H

#include <stddef.h>
#include <stdint.h>

#include <linux/netlink.h>

#define NL_BUFSIZE 4096

struct nl_msg {
	struct nlmsghdr *nlh;
	char buf[NL_BUFSIZE] __attribute__((aligned(NLMSG_ALIGNTO)));
};

/* start a message; returns the fixed header (hdrlen bytes, zeroed) */
void *nl_begin(struct nl_msg *m, uint16_t type, uint16_t flags, size_t hdrlen);

/* append an attribute; returns its payload or NULL when it does not fit */
void *nl_put(struct nl_msg *m, uint16_t type, const void *data, size_t len);
/* append raw bytes (aligned), no attribute header: a nested fixed header */
void *nl_append(struct nl_msg *m, const void *data, size_t len);
int nl_put_u32(struct nl_msg *m, uint16_t type, uint32_t v);
int nl_put_str(struct nl_msg *m, uint16_t type, const char *s);

struct nlattr *nl_nest_begin(struct nl_msg *m, uint16_t type);
void nl_nest_end(struct nl_msg *m, struct nlattr *nest);

/* a NETLINK_ROUTE / NETLINK_XFRM socket in the caller's current netns */
int nl_open(int proto);

/*
 * Send the request and wait for its answer. Without reply only the ACK is
 * expected. With reply, the first message of reply_type is copied there
 * (reply_len bytes of its payload, the fixed header). The receive buffer is
 * wiped afterwards: an error answer echoes the request, keys included.
 */
int nl_talk(int fd, struct nl_msg *m, uint16_t reply_type, void *reply, size_t reply_len);

/* wipe a message that carried keys */
void nl_wipe(struct nl_msg *m);

#endif
