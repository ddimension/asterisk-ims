/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 André Valentin <avalentin@marcant.net> */
/*
 * Named network namespaces, the way iproute2 keeps them: a bind mount of the
 * netns onto a file in a directory (default /run/netns), so `ip netns exec`
 * reaches them and they outlive the helper. Functions return 0 / an fd, or
 * -errno.
 */
#ifndef IMS_NETNS_H
#define IMS_NETNS_H

#define NETNS_DIR_DEFAULT "/run/netns"

/* create <dir>/<name> (EEXIST when it is there already) */
int netns_create(const char *dir, const char *name);
/* an fd for setns(); O_CLOEXEC */
int netns_open(const char *dir, const char *name);
int netns_delete(const char *dir, const char *name);

/* the caller's current netns, as an fd */
int netns_self(void);

/*
 * socket(domain, type, proto) inside the netns of nsfd: the calling thread
 * enters it, opens the socket and returns to its own netns. The socket stays
 * in nsfd's netns for its life, whoever uses it later.
 */
int netns_socket(int nsfd, int domain, int type, int proto);

/* a netlink socket (NETLINK_ROUTE, NETLINK_XFRM) inside nsfd's netns, with
 * the receive timeout nl_open sets */
int netns_nl_open(int nsfd, int proto);

/* write value to /proc/sys/<path> as seen inside nsfd's netns */
int netns_sysctl(int nsfd, const char *path, const char *value);

#endif
