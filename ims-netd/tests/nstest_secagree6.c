// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 André Valentin <avalentin@marcant.net>
/*
 * sec-agree over IPv6, inner and outer, with ims-netd's secagree.c on the
 * UE side, against the real kernel (`unshare -rnm`, exit 77 = skipped).
 * The live network (Vodafone DE over VoWiFi) is IPv6 only.
 *
 *   H (this process, "host"): veth h0 fd00:9::1, the tunnel SAs (if_id 7001)
 *   P ("ePDG"):   p0 fd00:9::2, p1 fd00:8::1, forwards
 *   C ("P-CSCF"): c0 fd00:8::2, 2001:db8:c::1 on lo; its side of the four
 *                 SAs set up by hand
 *   I (the line): ims1 (XFRM, if_id 7001, made in H, moved here),
 *                 2001:db8:a::10, default route over it
 *
 * UE ports 5062 (uc) / 5064 (us), P-CSCF ports 6100 (pc) / 6000 (ps).
 * Checks:
 *   1. secagree_reserve, secagree_apply
 *   2. UDP uc -> ps and back (the REGISTER and its answer)
 *   3. UDP pc -> us and back (a request from the network and our answer)
 *   4. TCP uc -> ps (a large request of ours)
 *   5. TCP pc -> us (the INVITE that Vodafone sends over TCP)
 *   6. plain text from ps to uc is dropped
 *   7. secagree_clear leaves no SA in I and no policy in H or I
 *   8. a failing apply (a policy already there) rolls everything back
 */

#define _GNU_SOURCE

#include <errno.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sched.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <linux/netlink.h>
#include <linux/xfrm.h>
#include <netinet/in.h>

#include "netns.h"
#include "nl.h"
#include "rtnl.h"
#include "secagree.h"
#include "xfrm.h"

#define IF_ID 7001
#define UC 5062
#define US 5064
#define PC 6100
#define PS 6000
#define SPI_PC 0x3001
#define SPI_PS 0x3002

#define UE_ADDR "2001:db8:a::10"
#define P_ADDR "2001:db8:c::1"

static const char *nsdir;
static int failures;

static void die(const char *what, int rc)
{
	fprintf(stderr, "FATAL %s: %s\n", what, strerror(rc < 0 ? -rc : rc));
	exit(1);
}

#define TRY(x) do { int rc_ = (x); if (rc_ < 0) die(#x, rc_); } while (0)

static void check(int ok, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	printf("%s ", ok ? "ok  " : "FAIL");
	vprintf(fmt, ap);
	printf("\n");
	va_end(ap);
	if (!ok)
		failures++;
}

static union ims_addr A(const char *s)
{
	union ims_addr a;

	if (ims_addr_parse(s, &a) != AF_INET6)
		die(s, -EINVAL);
	return a;
}

struct ns {
	const char *name;
	int fd, rt, xf;
};

static void nodad(int nsfd)
{
	/* the addresses are usable at once: no duplicate address detection */
	if (nsfd < 0) {
		FILE *f;

		for (int i = 0; i < 2; i++) {
			f = fopen(i ? "/proc/sys/net/ipv6/conf/all/accept_dad"
			            : "/proc/sys/net/ipv6/conf/default/accept_dad", "w");
			if (!f)
				die("accept_dad", -errno);
			fputs("0", f);
			fclose(f);
		}
		return;
	}
	TRY(netns_sysctl(nsfd, "net/ipv6/conf/default/accept_dad", "0"));
	TRY(netns_sysctl(nsfd, "net/ipv6/conf/all/accept_dad", "0"));
}

static void ns_make(struct ns *n, const char *name)
{
	n->name = name;
	TRY(netns_create(nsdir, name));
	TRY(n->fd = netns_open(nsdir, name));
	TRY(n->rt = netns_nl_open(n->fd, NETLINK_ROUTE));
	TRY(n->xf = netns_nl_open(n->fd, NETLINK_XFRM));
	nodad(n->fd);
	TRY(rtnl_link_set(n->rt, rtnl_link_index(n->rt, "lo"), true, 0));
}

static int idx(int rt, const char *name)
{
	int i = rtnl_link_index(rt, name);

	if (i < 0)
		die(name, i);
	return i;
}

static void addr(int rt, const char *dev, const char *a, int plen)
{
	union ims_addr x = A(a);

	TRY(rtnl_addr_add(rt, idx(rt, dev), AF_INET6, &x, plen));
}

static void route(int rt, const char *dst, int plen, const char *gw, const char *dev)
{
	union ims_addr d = A(dst), g;

	if (gw)
		g = A(gw);
	TRY(rtnl_route_add(rt, AF_INET6, &d, plen, gw ? &g : NULL, dev ? idx(rt, dev) : 0, 0));
}

static struct xfrm_sel_spec sel(const char *src, int slen, uint16_t sport,
                                const char *dst, int dlen, uint16_t dport)
{
	struct xfrm_sel_spec s = { .family = AF_INET6, .src_len = slen, .dst_len = dlen,
	                           .sport = sport, .dport = dport };

	s.src = A(src);
	s.dst = A(dst);
	return s;
}

static uint8_t k_tun_out[32], k_tun_in[32], e_tun_out[16], e_tun_in[16];
static uint8_t ck[16], ik[16];

static struct xfrm_sa_spec tsa(const char *src, const char *dst, uint32_t spi, const uint8_t *ak,
                               const uint8_t *ek, uint32_t if_id)
{
	struct xfrm_sa_spec s = {
		.family = AF_INET6, .spi = spi, .reqid = 1, .if_id = if_id, .tunnel = true,
		.replay_window = 32,
		.auth = { .name = "hmac(sha256)", .key = ak, .key_len = 32, .trunc_bits = 128 },
		.enc = { .name = "cbc(aes)", .key = ek, .key_len = 16 },
	};

	s.src = A(src);
	s.dst = A(dst);
	return s;
}

/* the tunnel as charon sets it up (host) and the ePDG's side */
static void tunnel(struct ns *P, int xf_h)
{
	struct xfrm_sa_spec s;
	struct xfrm_policy_spec p;

	s = tsa("fd00:9::1", "fd00:9::2", 0x1001, k_tun_out, e_tun_out, IF_ID);
	TRY(xfrm_sa_add(xf_h, &s));
	s.if_id = 0;
	TRY(xfrm_sa_add(P->xf, &s));
	s = tsa("fd00:9::2", "fd00:9::1", 0x1002, k_tun_in, e_tun_in, IF_ID);
	TRY(xfrm_sa_add(xf_h, &s));
	s.if_id = 0;
	TRY(xfrm_sa_add(P->xf, &s));

	p = (struct xfrm_policy_spec){ .dir = XDIR_OUT, .sel = sel("::", 0, 0, "::", 0, 0),
	                               .if_id = IF_ID, .priority = 2000, .tunnel = true, .reqid = 1 };
	p.tmpl_src = A("fd00:9::1");
	p.tmpl_dst = A("fd00:9::2");
	TRY(xfrm_policy_add(xf_h, &p));
	p.dir = XDIR_IN;
	p.tmpl_src = A("fd00:9::2");
	p.tmpl_dst = A("fd00:9::1");
	TRY(xfrm_policy_add(xf_h, &p));

	p = (struct xfrm_policy_spec){ .dir = XDIR_OUT, .tunnel = true, .reqid = 1,
	                               .sel = sel("::", 0, 0, UE_ADDR, 128, 0) };
	p.tmpl_src = A("fd00:9::2");
	p.tmpl_dst = A("fd00:9::1");
	TRY(xfrm_policy_add(P->xf, &p));
	p.dir = XDIR_FWD;
	p.sel = sel(UE_ADDR, 128, 0, "::", 0, 0);
	p.tmpl_src = A("fd00:9::1");
	p.tmpl_dst = A("fd00:9::2");
	TRY(xfrm_policy_add(P->xf, &p));
	p.dir = XDIR_IN;
	TRY(xfrm_policy_add(P->xf, &p));
}

/* the P-CSCF's side of the four SAs, the keys as TS 33.203 Annex I makes them */
static void pcscf_side(struct ns *C, const struct secagree_set *s)
{
	uint8_t ak[20];
	struct { const char *src, *dst; uint16_t sp, dp; uint32_t spi; int out; } r[4] = {
		{ UE_ADDR, P_ADDR, UC, PS, SPI_PS, 0 },
		{ P_ADDR, UE_ADDR, PC, US, s->spi_us, 1 },
		{ UE_ADDR, P_ADDR, US, PC, SPI_PC, 0 },
		{ P_ADDR, UE_ADDR, PS, UC, s->spi_uc, 1 },
	};

	memcpy(ak, ik, 16);
	memset(ak + 16, 0, 4);
	for (int i = 0; i < 4; i++) {
		struct xfrm_sel_spec se = sel(r[i].src, 128, r[i].sp, r[i].dst, 128, r[i].dp);
		struct xfrm_sa_spec sa = {
			.family = AF_INET6, .spi = r[i].spi, .reqid = 0x100 + (uint32_t)i, .replay_window = 32,
			.auth = { .name = "hmac(sha1)", .key = ak, .key_len = 20, .trunc_bits = 96 },
			.enc = { .name = "cbc(aes)", .key = ck, .key_len = 16 }, .has_sel = true, .sel = se,
		};
		struct xfrm_policy_spec p = { .dir = r[i].out ? XDIR_OUT : XDIR_IN, .sel = se,
		                              .priority = 1000, .reqid = 0x100 + (uint32_t)i };

		sa.src = A(r[i].src);
		sa.dst = A(r[i].dst);
		TRY(xfrm_sa_add(C->xf, &sa));
		p.tmpl_src = A(r[i].src);
		p.tmpl_dst = A(r[i].dst);
		TRY(xfrm_policy_add(C->xf, &p));
	}
}

static struct sockaddr_in6 sa6(const char *a, uint16_t port)
{
	struct sockaddr_in6 s = { .sin6_family = AF_INET6, .sin6_port = htons(port) };

	inet_pton(AF_INET6, a, &s.sin6_addr);
	return s;
}

static int sock_in(int nsfd, int type, const char *a, uint16_t port)
{
	struct sockaddr_in6 me = sa6(a, port);
	struct timeval tv = { .tv_sec = 3 };
	int one = 1, s = nsfd >= 0 ? netns_socket(nsfd, AF_INET6, type, 0) : socket(AF_INET6, type, 0);

	if (s < 0)
		return s;
	setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
	if (bind(s, (struct sockaddr *)&me, sizeof(me)) < 0) {
		int e = -errno;

		close(s);
		return e;
	}
	return s;
}

/* --- the P-CSCF's programs (children in C) -------------------------------- */

static void c_udp_echo(void)
{
	char buf[512];
	struct sockaddr_in6 peer;
	socklen_t pl = sizeof(peer);
	int s = sock_in(-1, SOCK_DGRAM, P_ADDR, PS);
	ssize_t n;

	if (s < 0)
		_exit(3);
	n = recvfrom(s, buf + 5, sizeof(buf) - 5, 0, (struct sockaddr *)&peer, &pl);
	if (n < 0)
		_exit(4);
	memcpy(buf, "echo:", 5);
	sendto(s, buf, (size_t)n + 5, 0, (struct sockaddr *)&peer, pl);
	_exit(0);
}

static void c_udp_request(void)
{
	char buf[64];
	struct sockaddr_in6 to = sa6(UE_ADDR, US);
	int s = sock_in(-1, SOCK_DGRAM, P_ADDR, PC);
	ssize_t n;

	if (s < 0)
		_exit(3);
	if (sendto(s, "request", 7, 0, (struct sockaddr *)&to, sizeof(to)) != 7)
		_exit(4);
	n = recv(s, buf, sizeof(buf) - 1, 0);
	_exit(n == 8 && !memcmp(buf, "response", 8) ? 0 : 5);
}

static void c_tcp_echo(void)
{
	char buf[512];
	int l = sock_in(-1, SOCK_STREAM, P_ADDR, PS), c;
	ssize_t n;

	if (l < 0 || listen(l, 1) < 0)
		_exit(3);
	c = accept(l, NULL, NULL);
	if (c < 0)
		_exit(4);
	n = recv(c, buf + 5, sizeof(buf) - 5, 0);
	if (n <= 0)
		_exit(5);
	memcpy(buf, "echo:", 5);
	send(c, buf, (size_t)n + 5, 0);
	usleep(200000);
	_exit(0);
}

static void c_tcp_invite(void)
{
	char buf[64];
	struct sockaddr_in6 to = sa6(UE_ADDR, US);
	int s = sock_in(-1, SOCK_STREAM, P_ADDR, PC);
	ssize_t n;

	if (s < 0)
		_exit(3);
	if (connect(s, (struct sockaddr *)&to, sizeof(to)) < 0)
		_exit(4);
	if (send(s, "INVITE", 6, 0) != 6)
		_exit(5);
	n = recv(s, buf, sizeof(buf) - 1, 0);
	_exit(n == 6 && !memcmp(buf, "200 OK", 6) ? 0 : 6);
}

/* plain text from ps to uc, past C's own policy (an attacker on the path) */
static void c_spoof(void)
{
	struct xfrm_userpolicy_info bypass = {
		.sel = { .family = AF_INET6 }, .dir = XFRM_POLICY_OUT, .action = XFRM_POLICY_ALLOW,
		.lft = { .soft_byte_limit = XFRM_INF, .hard_byte_limit = XFRM_INF,
		         .soft_packet_limit = XFRM_INF, .hard_packet_limit = XFRM_INF },
	};
	struct sockaddr_in6 me = sa6(P_ADDR, PS), to = sa6(UE_ADDR, UC);
	int s = socket(AF_INET6, SOCK_DGRAM, 0), one = 1;

	setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	if (s < 0 || setsockopt(s, IPPROTO_IPV6, IPV6_XFRM_POLICY, &bypass, sizeof(bypass)) < 0 ||
	    bind(s, (struct sockaddr *)&me, sizeof(me)) < 0)
		_exit(3);
	_exit(sendto(s, "spoof", 5, 0, (struct sockaddr *)&to, sizeof(to)) == 5 ? 0 : 4);
}

static pid_t spawn_in(int nsfd, void (*fn)(void))
{
	pid_t pid = fork();

	if (pid < 0)
		die("fork", -errno);
	if (pid == 0) {
		if (setns(nsfd, CLONE_NEWNET) < 0)
			_exit(2);
		fn();
		_exit(0);
	}
	return pid;
}

static int child_rc(pid_t pid)
{
	int st;

	waitpid(pid, &st, 0);
	return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

/* is there an SA (dst, spi) in fd's netns? a DELSA answers ESRCH when not;
 * this one is the test's end, so deleting it is fine */
static int sa_gone(int fd, const char *src, const char *dst, uint32_t spi)
{
	union ims_addr s = A(src), d = A(dst);

	return xfrm_sa_del(fd, AF_INET6, &s, &d, spi) == -ESRCH;
}

int main(int argc, char **argv)
{
	struct ns P, C, I;
	struct secagree_set set = { 0 }, set2 = { 0 };
	struct secagree_nl nl;
	union ims_addr ue, pc;
	struct sockaddr_in6 to;
	char buf[256];
	const char *step;
	pid_t pid;
	int rt_h, xf_h, s_uc, s_us, t, n, rc;

	if (argc != 2) {
		fprintf(stderr, "usage: %s NETNS_DIR (run under unshare -rnm)\n", argv[0]);
		return 2;
	}
	nsdir = argv[1];
	if (geteuid() != 0) {
		printf("SKIP not root in a user namespace (unshare -rnm missing?)\n");
		return 77;
	}
	for (size_t i = 0; i < sizeof(k_tun_out); i++) {
		k_tun_out[i] = 0x11;
		k_tun_in[i] = 0x22;
	}
	for (size_t i = 0; i < 16; i++) {
		e_tun_out[i] = 0xaa;
		e_tun_in[i] = 0xbb;
		ck[i] = (uint8_t)(0x30 + i);
		ik[i] = (uint8_t)(0x60 + i);
	}

	nodad(-1);
	TRY(rt_h = nl_open(NETLINK_ROUTE));
	TRY(xf_h = nl_open(NETLINK_XFRM));
	TRY(rtnl_link_set(rt_h, idx(rt_h, "lo"), true, 0));
	ns_make(&P, "ims6-test-epdg");
	ns_make(&C, "ims6-test-pcscf");
	ns_make(&I, "ims6-test-line");

	TRY(rtnl_veth_add(rt_h, "h0", "p0"));
	TRY(rtnl_link_set_netns(rt_h, idx(rt_h, "p0"), P.fd));
	addr(rt_h, "h0", "fd00:9::1", 64);
	TRY(rtnl_link_set(rt_h, idx(rt_h, "h0"), true, 0));
	addr(P.rt, "p0", "fd00:9::2", 64);
	TRY(rtnl_link_set(P.rt, idx(P.rt, "p0"), true, 0));

	TRY(rtnl_veth_add(P.rt, "p1", "c0"));
	TRY(rtnl_link_set_netns(P.rt, idx(P.rt, "c0"), C.fd));
	addr(P.rt, "p1", "fd00:8::1", 64);
	TRY(rtnl_link_set(P.rt, idx(P.rt, "p1"), true, 0));
	TRY(netns_sysctl(P.fd, "net/ipv6/conf/all/forwarding", "1"));
	route(P.rt, P_ADDR, 128, "fd00:8::2", NULL);
	route(P.rt, UE_ADDR, 128, "fd00:9::1", NULL);
	addr(C.rt, "c0", "fd00:8::2", 64);
	TRY(rtnl_link_set(C.rt, idx(C.rt, "c0"), true, 0));
	addr(C.rt, "lo", P_ADDR, 128);
	route(C.rt, "::", 0, "fd00:8::1", NULL);

	TRY(rtnl_xfrm_add(rt_h, "ims1", IF_ID, 0));
	TRY(rtnl_link_set_netns(rt_h, idx(rt_h, "ims1"), I.fd));
	TRY(rtnl_link_set(I.rt, idx(I.rt, "ims1"), true, 1400));
	addr(I.rt, "ims1", UE_ADDR, 128);
	route(I.rt, "::", 0, NULL, "ims1");
	tunnel(&P, xf_h);
	usleep(300000);

	/* 1. the UE's side through secagree.c */
	nl = (struct secagree_nl){ .xf_ns = I.xf, .xf_host = xf_h, .if_id = IF_ID };
	ue = A(UE_ADDR);
	pc = A(P_ADDR);
	rc = secagree_reserve(&nl, &set, AF_INET6, &ue, &pc, UC, US, 0x1500);
	check(rc == 0 && set.spi_uc >= 0x1000 && set.spi_us >= 0x1000 && set.spi_uc != set.spi_us,
	      "1a. secagree_reserve: two inbound SPIs (%s)", rc ? strerror(-rc) : "ok");
	rc = secagree_apply(&nl, &set, "hmac-sha-1-96", "aes-cbc", SPI_PC, SPI_PS, PC, PS, ck, ik, &step);
	check(rc == 0 && set.state == SA_ACTIVE, "1b. secagree_apply hmac-sha-1-96/aes-cbc (%s%s%s)",
	      rc ? step : "ok", rc ? ": " : "", rc ? strerror(-rc) : "");
	if (rc)
		goto out;
	pcscf_side(&C, &set);

	TRY(s_uc = sock_in(I.fd, SOCK_DGRAM, UE_ADDR, UC));
	TRY(s_us = sock_in(I.fd, SOCK_DGRAM, UE_ADDR, US));

	/* 2. UDP uc -> ps and back */
	pid = spawn_in(C.fd, c_udp_echo);
	usleep(200000);
	to = sa6(P_ADDR, PS);
	sendto(s_uc, "register", 8, 0, (struct sockaddr *)&to, sizeof(to));
	n = (int)recv(s_uc, buf, sizeof(buf) - 1, 0);
	check(n == 13 && !memcmp(buf, "echo:register", 13) && child_rc(pid) == 0,
	      "2. UDP uc -> ps inside the SAs, the answer back to uc");

	/* 3. UDP pc -> us, our answer us -> pc */
	pid = spawn_in(C.fd, c_udp_request);
	{
		struct sockaddr_in6 from;
		socklen_t fl = sizeof(from);

		n = (int)recvfrom(s_us, buf, sizeof(buf) - 1, 0, (struct sockaddr *)&from, &fl);
		if (n == 7)
			sendto(s_us, "response", 8, 0, (struct sockaddr *)&from, fl);
		check(n == 7 && ntohs(from.sin6_port) == PC && child_rc(pid) == 0,
		      "3. UDP pc -> us (a request from the network) and the answer us -> pc");
	}

	/* 4. TCP uc -> ps */
	pid = spawn_in(C.fd, c_tcp_echo);
	usleep(200000);
	t = sock_in(I.fd, SOCK_STREAM, UE_ADDR, UC);
	to = sa6(P_ADDR, PS);
	rc = t >= 0 && connect(t, (struct sockaddr *)&to, sizeof(to)) == 0 &&
	     send(t, "big-register", 12, 0) == 12;
	n = rc ? (int)recv(t, buf, sizeof(buf) - 1, 0) : -1;
	check(n == 17 && !memcmp(buf, "echo:big-register", 17) && child_rc(pid) == 0,
	      "4. TCP uc -> ps inside the SAs");
	if (t >= 0)
		close(t);

	/* 5. TCP pc -> us: the network's INVITE */
	t = sock_in(I.fd, SOCK_STREAM, UE_ADDR, US);
	TRY(t);
	TRY(listen(t, 1) < 0 ? -errno : 0);
	pid = spawn_in(C.fd, c_tcp_invite);
	{
		int c = accept(t, NULL, NULL);

		n = c >= 0 ? (int)recv(c, buf, sizeof(buf) - 1, 0) : -1;
		if (n == 6)
			send(c, "200 OK", 6, 0);
		check(n == 6 && !memcmp(buf, "INVITE", 6) && child_rc(pid) == 0,
		      "5. TCP pc -> us (an INVITE) and our answer on that connection");
		if (c >= 0)
			close(c);
	}
	close(t);

	/* 6. plain text to the protected port */
	pid = spawn_in(C.fd, c_spoof);
	check(child_rc(pid) == 0, "6a. the spoofer sent its plain-text datagram");
	n = (int)recv(s_uc, buf, sizeof(buf) - 1, 0);
	check(n < 0, "6. plain text ps -> uc is dropped");

	/* 7. clear: nothing left of the set */
	{
		struct secagree_set copy = set;
		struct xfrm_sel_spec down = sel(P_ADDR, 128, PS, UE_ADDR, 128, UC);

		secagree_clear(&nl, &set);
		check(set.state == SA_NONE, "7a. secagree_clear: the set is empty");
		check(sa_gone(I.xf, UE_ADDR, P_ADDR, SPI_PS) && sa_gone(I.xf, UE_ADDR, P_ADDR, SPI_PC) &&
		      sa_gone(I.xf, P_ADDR, UE_ADDR, copy.spi_uc) && sa_gone(I.xf, P_ADDR, UE_ADDR, copy.spi_us),
		      "7b. no SA left in the line netns");
		check(xfrm_policy_del(xf_h, XDIR_IN, &down, IF_ID) == -ENOENT &&
		      xfrm_policy_del(I.xf, XDIR_IN, &down, 0) == -ENOENT,
		      "7c. no inbound policy left in the host or the line netns");
	}

	/* 8. a failing apply rolls back: a host policy with the same selector
	 * is there already (EEXIST on the second inbound row) */
	{
		struct xfrm_policy_spec blocker = { .dir = XDIR_IN, .priority = 1000, .if_id = IF_ID,
		                                    .sel = sel(P_ADDR, 128, PS, UE_ADDR, 128, UC) };
		struct xfrm_sel_spec up = sel(UE_ADDR, 128, UC, P_ADDR, 128, PS);
		struct xfrm_sel_spec down1 = sel(P_ADDR, 128, PC, UE_ADDR, 128, US);
		struct secagree_set copy;

		blocker.tmpl_src = A(P_ADDR);
		blocker.tmpl_dst = A(UE_ADDR);
		TRY(xfrm_policy_add(xf_h, &blocker));
		rc = secagree_reserve(&nl, &set2, AF_INET6, &ue, &pc, UC, US, 0x1504);
		copy = set2;
		rc = rc ? rc : secagree_apply(&nl, &set2, "hmac-md5-96", "null", SPI_PC, SPI_PS, PC, PS, ck, ik,
		                             &step);
		check(rc == -EEXIST && set2.state == SA_NONE, "8a. apply fails on the blocker (%s: %s)",
		      step ? step : "-", strerror(-rc));
		check(xfrm_policy_del(I.xf, XDIR_OUT, &up, 0) == -ENOENT &&
		      xfrm_policy_del(xf_h, XDIR_IN, &down1, IF_ID) == -ENOENT &&
		      xfrm_policy_del(I.xf, XDIR_IN, &down1, 0) == -ENOENT,
		      "8b. the policies it had set are gone again");
		check(sa_gone(I.xf, UE_ADDR, P_ADDR, SPI_PS) && sa_gone(I.xf, P_ADDR, UE_ADDR, copy.spi_uc) &&
		      sa_gone(I.xf, P_ADDR, UE_ADDR, copy.spi_us),
		      "8c. its SAs and the reservation are gone again");
		/* not the set's: the rollback leaves it */
		check(xfrm_policy_del(xf_h, XDIR_IN, &blocker.sel, IF_ID) == 0,
		      "8d. the clashing policy (not the set's) is still there");
	}

	/* 9. two slots: a refresh's rows must not clash with the active set */
	{
		struct secagree_set a = { .state = SA_ACTIVE, .family = AF_INET6, .ue = ue, .pc = pc,
		                          .port_uc = UC, .port_us = US, .port_pc = PC, .port_ps = PS,
		                          .spi_pc = SPI_PC, .spi_ps = SPI_PS };
		struct secagree_set b = { .family = AF_INET6, .ue = ue, .pc = pc,
		                          .port_uc = UC, .port_us = US };

		check(secagree_conflict(&b, &a), "9a. the same client port clashes");
		b.port_uc = UC + 10;
		check(!secagree_conflict(&b, &a), "9b. a new client port, same server port: fine (reserve)");
		b.port_pc = PC;
		b.port_ps = PS;
		b.spi_pc = SPI_PC + 100;
		b.spi_ps = SPI_PS + 100;
		check(secagree_conflict(&b, &a), "9c. the same P-CSCF client port with our port_us clashes");
		b.port_pc = PC + 10;
		check(!secagree_conflict(&b, &a), "9d. new P-CSCF client port: fine (apply)");
		b.spi_ps = SPI_PC;
		check(secagree_conflict(&b, &a), "9e. a P-CSCF SPI in use clashes");
	}

	/* 10. leftovers of a crash: the host's sec-agree policies of this
	 * if_id go, a tunnel-mode one (charon's) and another priority stay */
	{
		struct xfrm_policy_spec ours = { .dir = XDIR_IN, .priority = SECAGREE_PRIORITY, .if_id = IF_ID,
		                                 .sel = sel(P_ADDR, 128, PS, UE_ADDR, 128, UC) };
		struct xfrm_policy_spec theirs = { .dir = XDIR_IN, .priority = 2000, .if_id = IF_ID,
		                                   .sel = sel(P_ADDR, 128, PC, UE_ADDR, 128, US) };
		struct xfrm_policy_spec tun = { .dir = XDIR_IN, .priority = SECAGREE_PRIORITY, .if_id = IF_ID,
		                                .tunnel = true,
		                                .sel = sel(P_ADDR, 128, PC, UE_ADDR, 128, UC) };

		ours.tmpl_src = theirs.tmpl_src = tun.tmpl_src = A(P_ADDR);
		ours.tmpl_dst = theirs.tmpl_dst = tun.tmpl_dst = A(UE_ADDR);
		TRY(xfrm_policy_add(xf_h, &ours));
		TRY(xfrm_policy_add(xf_h, &theirs));
		TRY(xfrm_policy_add(xf_h, &tun));
		rc = xfrm_policy_flush_ours(xf_h, IF_ID, SECAGREE_PRIORITY);
		check(rc == 1, "10a. one leftover host policy removed (%d)", rc);
		check(xfrm_policy_del(xf_h, XDIR_IN, &theirs.sel, IF_ID) == 0 &&
		      xfrm_policy_del(xf_h, XDIR_IN, &tun.sel, IF_ID) == 0,
		      "10b. another priority and a tunnel-mode policy stay");
		rc = secagree_reserve(&nl, &set2, AF_INET6, &ue, &pc, UC, US, 0x1504);
		check(rc == 0, "10c. a reservation for the flush test");
		rc = xfrm_flush(I.xf);
		check(rc == 0 && sa_gone(I.xf, P_ADDR, UE_ADDR, set2.spi_uc),
		      "10d. xfrm_flush empties the line netns");
		memset(&set2, 0, sizeof(set2));
	}

out:
	netns_delete(nsdir, I.name);
	netns_delete(nsdir, C.name);
	netns_delete(nsdir, P.name);
	printf("%s\n", failures ? "FAILED" : "PASSED");
	return failures ? 1 : 0;
}
