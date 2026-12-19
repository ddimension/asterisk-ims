/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 André Valentin <avalentin@marcant.net> */
/*
 * Checks 0100-pjsip-tcp-socket-factory.patch against libpjsip: the TCP
 * listener and an outgoing connection use the sockets sock_create() made,
 * bound to the fixed ports sec-agree needs (us = 5064 listens, uc = 5062
 * connects). Built and run by test-tcp-socket-factory.sh.
 */
#include <pjsip.h>
#include <pjlib-util.h>
#include <pjlib.h>

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define UC 5062
#define US 5064
#define PEER 7000

static int calls_listener, calls_out, failures;

static void check(int ok, const char *what)
{
	printf("%s %s\n", ok ? "ok  " : "FAIL", what);
	if (!ok)
		failures++;
}

static int bound(int port)
{
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) };
	int one = 1, s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);

	inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
	setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	if (s < 0 || bind(s, (struct sockaddr *)&a, sizeof(a)) < 0)
		return -1;
	return s;
}

/* what ims-netd's `socket <line> tcp 6 <port>` gives res_pjsip_ims */
static pj_status_t make(void *user, int af, const pj_sockaddr *rem, pj_sock_t *sock)
{
	int s;

	(void)user;
	if (af != pj_AF_INET())
		return PJ_EINVAL;
	s = bound(rem ? UC : US);
	if (rem)
		calls_out++;
	else
		calls_listener++;
	if (s < 0)
		return PJ_RETURN_OS_ERROR(errno);
	*sock = s;
	return PJ_SUCCESS;
}

int main(void)
{
	pj_caching_pool cp;
	pjsip_endpoint *endpt;
	pjsip_tcp_transport_cfg cfg;
	pjsip_tpfactory *factory;
	pjsip_transport *tp = NULL;
	pjsip_tpselector sel;
	pj_sockaddr rem;
	pj_str_t lo = pj_str("127.0.0.1");
	struct sockaddr_in peer;
	socklen_t pl = sizeof(peer);
	pj_time_val tv = { 0, 50 };
	int lsock, c = -1;

	pj_log_set_level(1);
	if (pj_init() || pjlib_util_init())
		return 1;
	pj_caching_pool_init(&cp, NULL, 0);
	if (pjsip_endpt_create(&cp.factory, "test", &endpt))
		return 1;

	pjsip_tcp_transport_cfg_default(&cfg, pj_AF_INET());
	pj_sockaddr_init(pj_AF_INET(), &cfg.bind_addr, &lo, US);
	cfg.sock_create = make;
	check(pjsip_tcp_transport_start3(endpt, &cfg, &factory) == PJ_SUCCESS, "the TCP factory starts");
	check(calls_listener == 1, "the listener's socket came from sock_create");
	check(pj_sockaddr_get_port(&factory->local_addr) == US, "the listener is on the fixed port us");

	/* incoming: a connection to us */
	{
		struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(US) };
		int s = socket(AF_INET, SOCK_STREAM, 0);

		inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
		check(connect(s, (struct sockaddr *)&a, sizeof(a)) == 0, "a connection to us is accepted");
		close(s);
	}

	/* outgoing: pjsip connects from uc */
	lsock = bound(PEER);
	listen(lsock, 1);
	pj_sockaddr_init(pj_AF_INET(), &rem, &lo, PEER);
	memset(&sel, 0, sizeof(sel));
	sel.type = PJSIP_TPSELECTOR_LISTENER;
	sel.u.listener = factory;
	check(pjsip_endpt_acquire_transport2(endpt, PJSIP_TRANSPORT_TCP, &rem, sizeof(pj_sockaddr_in), &sel,
	                                     NULL, &tp) == PJ_SUCCESS, "an outgoing transport is created");
	for (int i = 0; i < 40 && c < 0; i++) {
		struct timeval t = { 0, 0 };
		fd_set r;

		pjsip_endpt_handle_events(endpt, &tv);
		FD_ZERO(&r);
		FD_SET(lsock, &r);
		if (select(lsock + 1, &r, NULL, NULL, &t) > 0)
			c = accept(lsock, (struct sockaddr *)&peer, &pl);
	}
	check(calls_out == 1, "its socket came from sock_create");
	check(c >= 0 && ntohs(peer.sin_port) == UC, "the connection comes from the fixed port uc");

	if (tp)
		pjsip_transport_dec_ref(tp);
	if (c >= 0)
		close(c);
	close(lsock);
	printf("%s\n", failures ? "FAILED" : "PASSED");
	return failures ? 1 : 0;
}
