/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 André Valentin <avalentin@marcant.net> */
/*
 * ims-netctl: a client of ims-netd's control socket (ctl.h).
 *
 *   ims-netctl [-s socket] aka <identity> <RAND hex> <AUTN hex>
 *   ims-netctl [-s socket] identity <line>
 *   ims-netctl [-s socket] status
 *
 * `aka` is exactly strongSwan ext-aka's program interface (wwand-ims
 * src/strongswan/ext_aka): charon runs `<program> aka <identity> <RAND>
 * <AUTN>` and reads RES/CK/IK or AUTS from stdout, exit 0; so
 * `charon.plugins.ext-aka.program = /usr/sbin/ims-netctl`. Errors go to
 * stderr with exit 1. Never prints key material anywhere but stdout.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>

#include "ctl.h"

static int usage(const char *me)
{
	fprintf(stderr, "usage: %s [-s socket] aka <identity> <RAND> <AUTN> | identity <line> | config <line> | status\n", me);
	return 2;
}

int main(int argc, char **argv)
{
	const char *path = CTL_SOCKET_DEFAULT, *me = argv[0];
	char req[CTL_MSG_MAX], ans[CTL_MSG_MAX];
	struct sockaddr_un sa = { .sun_family = AF_UNIX };
	struct timeval tv = { .tv_sec = 30 };
	ssize_t got;
	int fd, n, i;

	if (argc > 2 && !strcmp(argv[1], "-s")) {
		path = argv[2];
		argc -= 2;
		argv += 2;
	}
	if (argc < 2)
		return usage(me);
	if (!strcmp(argv[1], "aka") && argc == 5) {
		for (i = 2; i < 5; i++)
			if (strpbrk(argv[i], " \r\n"))
				return usage(me);
		n = snprintf(req, sizeof(req), "aka %s %s %s", argv[2], argv[3], argv[4]);
	} else if (!strcmp(argv[1], "identity") && argc == 3 && !strpbrk(argv[2], " \r\n")) {
		n = snprintf(req, sizeof(req), "identity %s", argv[2]);
	} else if (!strcmp(argv[1], "config") && argc == 3 && !strpbrk(argv[2], " \r\n")) {
		n = snprintf(req, sizeof(req), "config %s", argv[2]);
	} else if (!strcmp(argv[1], "status") && argc == 2) {
		n = snprintf(req, sizeof(req), "status");
	} else {
		return usage(me);
	}
	if (n < 0 || (size_t)n >= sizeof(req) || strlen(path) >= sizeof(sa.sun_path))
		return usage(me);
	memcpy(sa.sun_path, path, strlen(path) + 1);

	fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
	if (fd < 0 || connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		fprintf(stderr, "%s: %s: %s\n", me, path, strerror(errno));
		return 1;
	}
	/* an AKA waits for the card: the router allows 8 s, we allow 30 */
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	if (send(fd, req, (size_t)n, MSG_NOSIGNAL) < 0) {
		fprintf(stderr, "%s: send: %s\n", me, strerror(errno));
		return 1;
	}
	got = recv(fd, ans, sizeof(ans) - 1, 0);
	close(fd);
	if (got <= 0) {
		fprintf(stderr, "%s: no answer from ims-netd\n", me);
		return 1;
	}
	ans[got] = 0;
	if (!strncmp(ans, "ERR", 3)) {
		fputs(ans, stderr);
		explicit_bzero(ans, sizeof(ans));
		return 1;
	}
	if (!strncmp(ans, "OK\n", 3))
		fputs(ans + 3, stdout);
	else if (!strncmp(ans, "OK ", 3))
		fputs(ans + 3, stdout);
	else
		fputs(ans, stdout);
	explicit_bzero(ans, sizeof(ans));
	return fflush(stdout) ? 1 : 0;
}
