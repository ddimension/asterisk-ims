// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 André Valentin <avalentin@marcant.net>
// Netlink plumbing; nl_talk/nl_put from wwand io/src/wwand-xfrm.c.

#define _GNU_SOURCE

#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/time.h>

#include "nl.h"

void *
nl_begin(struct nl_msg *m, uint16_t type, uint16_t flags, size_t hdrlen)
{
	memset(m->buf, 0, sizeof(m->buf));
	m->nlh = (struct nlmsghdr *)m->buf;
	m->nlh->nlmsg_len = NLMSG_LENGTH(hdrlen);
	m->nlh->nlmsg_type = type;
	m->nlh->nlmsg_flags = flags;

	return NLMSG_DATA(m->nlh);
}

void *
nl_put(struct nl_msg *m, uint16_t type, const void *data, size_t len)
{
	struct nlmsghdr *nlh = m->nlh;
	struct nlattr *nla;

	if (NLMSG_ALIGN(nlh->nlmsg_len) + NLA_HDRLEN + NLA_ALIGN(len) > sizeof(m->buf))
		return NULL;

	nla = (struct nlattr *)((char *)nlh + NLMSG_ALIGN(nlh->nlmsg_len));
	nla->nla_type = type;
	nla->nla_len = NLA_HDRLEN + len;
	if (data)
		memcpy((char *)nla + NLA_HDRLEN, data, len);
	else
		memset((char *)nla + NLA_HDRLEN, 0, len);
	nlh->nlmsg_len = NLMSG_ALIGN(nlh->nlmsg_len) + NLA_ALIGN(nla->nla_len);

	return (char *)nla + NLA_HDRLEN;
}

void *
nl_append(struct nl_msg *m, const void *data, size_t len)
{
	struct nlmsghdr *nlh = m->nlh;
	char *p;

	if (NLMSG_ALIGN(nlh->nlmsg_len) + NLMSG_ALIGN(len) > sizeof(m->buf))
		return NULL;

	p = (char *)nlh + NLMSG_ALIGN(nlh->nlmsg_len);
	if (data)
		memcpy(p, data, len);
	else
		memset(p, 0, len);
	nlh->nlmsg_len = NLMSG_ALIGN(nlh->nlmsg_len) + NLMSG_ALIGN(len);

	return p;
}

int
nl_put_u32(struct nl_msg *m, uint16_t type, uint32_t v)
{
	return nl_put(m, type, &v, sizeof(v)) ? 0 : -EMSGSIZE;
}

int
nl_put_str(struct nl_msg *m, uint16_t type, const char *s)
{
	return nl_put(m, type, s, strlen(s) + 1) ? 0 : -EMSGSIZE;
}

struct nlattr *
nl_nest_begin(struct nl_msg *m, uint16_t type)
{
	struct nlattr *nest = (struct nlattr *)((char *)m->nlh + NLMSG_ALIGN(m->nlh->nlmsg_len));

	if (!nl_put(m, type, NULL, 0))
		return NULL;

	return nest;
}

void
nl_nest_end(struct nl_msg *m, struct nlattr *nest)
{
	nest->nla_len = (char *)m->nlh + m->nlh->nlmsg_len - (char *)nest;
}

int
nl_open(int proto)
{
	struct timeval tv = { .tv_sec = 2 };
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, proto);

	if (fd < 0)
		return -errno;

	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	return fd;
}

int
nl_talk(int fd, struct nl_msg *m, uint16_t reply_type, void *reply, size_t reply_len)
{
	static uint32_t seq;
	struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
	char buf[NL_BUFSIZE * 2] __attribute__((aligned(NLMSG_ALIGNTO)));
	struct nlmsghdr *nlh = m->nlh, *r;
	ssize_t n;
	int rc = -EPROTO;

	nlh->nlmsg_flags |= NLM_F_REQUEST | (reply ? 0 : NLM_F_ACK);
	nlh->nlmsg_seq = __atomic_add_fetch(&seq, 1, __ATOMIC_RELAXED);

	if (sendto(fd, nlh, nlh->nlmsg_len, 0, (struct sockaddr *)&sa, sizeof(sa)) < 0)
		return -errno;

	for (;;) {
		do {
			n = recv(fd, buf, sizeof(buf), MSG_TRUNC);
		} while (n < 0 && errno == EINTR);

		if (n < 0) {
			rc = (errno == EAGAIN) ? -ETIMEDOUT : -errno;
			goto out;
		}
		/* MSG_TRUNC: n is the datagram's real length */
		if ((size_t)n > sizeof(buf)) {
			rc = -EMSGSIZE;
			goto out;
		}

		for (r = (struct nlmsghdr *)buf; n > 0 && NLMSG_OK(r, (size_t)n); r = NLMSG_NEXT(r, n)) {
			if (r->nlmsg_seq != nlh->nlmsg_seq)
				continue;

			if (r->nlmsg_type == NLMSG_ERROR) {
				struct nlmsgerr *e = NLMSG_DATA(r);

				if (r->nlmsg_len < NLMSG_LENGTH(sizeof(*e)))
					rc = -EPROTO;
				else
					rc = e->error;
				if (!rc && reply)
					rc = -ENOMSG;
				goto out;
			}

			if (reply && r->nlmsg_type == reply_type) {
				if (r->nlmsg_len < NLMSG_LENGTH(reply_len)) {
					rc = -EPROTO;
					goto out;
				}
				memcpy(reply, NLMSG_DATA(r), reply_len);
				rc = 0;
				goto out;
			}
		}
	}

out:
	explicit_bzero(buf, sizeof(buf));
	return rc;
}

void
nl_wipe(struct nl_msg *m)
{
	explicit_bzero(m->buf, sizeof(m->buf));
}
