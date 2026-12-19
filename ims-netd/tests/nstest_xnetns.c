// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 André Valentin <avalentin@marcant.net>
/*
 * A line's network, built with ims-netd's own netlink code, against the real
 * kernel: run as root in a user + mount namespace (`unshare -rnm`, see
 * CMakeLists.txt); exit 77 (skipped) when that is not possible.
 *
 *   H (this process, "host"): veth h0 10.9.0.1, the tunnel SAs (if_id 7001)
 *   P ("ePDG"):   veth p0 10.9.0.2, forwards to C
 *   C ("P-CSCF"): 198.51.100.1 on lo, veth c0 10.8.0.2 behind P
 *   I (the line): ims1 (XFRM, if_id 7001, made in H, moved here),
 *                 192.0.2.10, default route over it
 *
 * Checks (docs/spike.md 0.1):
 *   1. a UDP socket made in I, used by this process in H, reaches C's echo
 *      through the tunnel; no SA exists in I
 *   2. sec-agree transport ESP nested in the tunnel, with the inbound
 *      policies in H (if_id 7001) and the inbound SA in I carrying the if_id
 *   3. plain text from C to the protected port does not reach the socket;
 *      the guard is the inbound policy in H (3b, 3c)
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
#include "xfrm.h"

#define IF_ID 7001
#define SIP_UE 5060
#define SIP_P 7777

static const char *nsdir;
static int failures;

static void
die(const char *what, int rc)
{
	fprintf(stderr, "FATAL %s: %s\n", what, strerror(rc < 0 ? -rc : rc));
	exit(1);
}

#define TRY(x) do { int rc_ = (x); if (rc_ < 0) die(#x, rc_); } while (0)

static void
check(int ok, const char *fmt, ...)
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

static union ims_addr
A(const char *s)
{
	union ims_addr a;

	if (ims_addr_parse(s, &a) < 0)
		die(s, -EINVAL);
	return a;
}

struct ns {
	const char *name;
	int fd, rt, xf;
};

static void
ns_make(struct ns *n, const char *name)
{
	n->name = name;
	TRY(netns_create(nsdir, name));
	TRY(n->fd = netns_open(nsdir, name));
	TRY(n->rt = netns_nl_open(n->fd, NETLINK_ROUTE));
	TRY(n->xf = netns_nl_open(n->fd, NETLINK_XFRM));
	TRY(rtnl_link_set(n->rt, rtnl_link_index(n->rt, "lo"), true, 0));
}

static int
idx(int rt, const char *name)
{
	int i = rtnl_link_index(rt, name);

	if (i < 0)
		die(name, i);
	return i;
}

static void
addr(int rt, const char *dev, const char *a, int plen)
{
	union ims_addr x = A(a);

	TRY(rtnl_addr_add(rt, idx(rt, dev), AF_INET, &x, plen));
}

static void
route(int rt, const char *dst, int plen, const char *gw, const char *dev)
{
	union ims_addr d = A(dst), g;

	if (gw)
		g = A(gw);
	TRY(rtnl_route_add(rt, AF_INET, &d, plen, gw ? &g : NULL, dev ? idx(rt, dev) : 0, 0));
}

static struct xfrm_sel_spec
sel_host(const char *src, uint16_t sport, const char *dst, uint16_t dport)
{
	struct xfrm_sel_spec s = { .family = AF_INET, .src_len = 32, .dst_len = 32,
	                           .sport = sport, .dport = dport };

	s.src = A(src);
	s.dst = A(dst);
	return s;
}

static const struct xfrm_sel_spec SEL_ANY = { .family = AF_INET };

static uint8_t k_tun_out[20], k_tun_in[20], e_tun_out[16], e_tun_in[16];
static uint8_t k_sa_out[20], k_sa_in[20], e_sa_out[16], e_sa_in[16];

static struct xfrm_sa_spec
sa(const char *src, const char *dst, uint32_t spi, bool tunnel,
   const uint8_t *ak, size_t aklen, const char *aname, unsigned trunc,
   const uint8_t *ek, uint32_t if_id)
{
	struct xfrm_sa_spec s = {
		.family = AF_INET, .spi = spi, .reqid = tunnel ? 1 : 0, .if_id = if_id,
		.tunnel = tunnel, .replay_window = 32,
		.auth = { .name = aname, .key = ak, .key_len = aklen, .trunc_bits = trunc },
		.enc = { .name = "cbc(aes)", .key = ek, .key_len = 16 },
	};

	s.src = A(src);
	s.dst = A(dst);
	return s;
}

/* the line's tunnel, as charon will set it up (host side) and the ePDG */
static void
tunnel(struct ns *P, int xf_h)
{
	struct xfrm_sa_spec s;
	struct xfrm_policy_spec p;

	s = sa("10.9.0.1", "10.9.0.2", 0x1001, true, k_tun_out, 32, "hmac(sha256)", 128, e_tun_out, IF_ID);
	TRY(xfrm_sa_add(xf_h, &s));
	s.if_id = 0;
	TRY(xfrm_sa_add(P->xf, &s));

	s = sa("10.9.0.2", "10.9.0.1", 0x1002, true, k_tun_in, 32, "hmac(sha256)", 128, e_tun_in, IF_ID);
	TRY(xfrm_sa_add(xf_h, &s));
	s.if_id = 0;
	TRY(xfrm_sa_add(P->xf, &s));

	p = (struct xfrm_policy_spec){ .dir = XDIR_OUT, .sel = SEL_ANY, .if_id = IF_ID,
	                               .priority = 2000, .tunnel = true, .reqid = 1 };
	p.tmpl_src = A("10.9.0.1");
	p.tmpl_dst = A("10.9.0.2");
	TRY(xfrm_policy_add(xf_h, &p));

	p.dir = XDIR_IN;
	p.tmpl_src = A("10.9.0.2");
	p.tmpl_dst = A("10.9.0.1");
	TRY(xfrm_policy_add(xf_h, &p));

	/* the ePDG: towards the UE out, from the UE forwarded to the P-CSCF */
	p = (struct xfrm_policy_spec){ .dir = XDIR_OUT, .tunnel = true, .reqid = 1,
	                               .sel = sel_host("198.51.100.1", 0, "192.0.2.10", 0) };
	p.sel.src_len = 0;
	p.sel.src = A("0.0.0.0");
	p.tmpl_src = A("10.9.0.2");
	p.tmpl_dst = A("10.9.0.1");
	TRY(xfrm_policy_add(P->xf, &p));

	p.dir = XDIR_FWD;
	p.sel = sel_host("192.0.2.10", 0, "0.0.0.0", 0);
	p.sel.dst_len = 0;
	p.tmpl_src = A("10.9.0.1");
	p.tmpl_dst = A("10.9.0.2");
	TRY(xfrm_policy_add(P->xf, &p));
}

/*
 * sec-agree, one port pair (UE 5060 <-> P-CSCF 7777), split across the netns
 * the way docs/spike.md 0.1 found it must be.
 */
static void
secagree(struct ns *I, struct ns *C, int xf_h)
{
	struct xfrm_sa_spec s;
	struct xfrm_policy_spec p;
	struct xfrm_sel_spec up = sel_host("192.0.2.10", SIP_UE, "198.51.100.1", SIP_P);
	struct xfrm_sel_spec down = sel_host("198.51.100.1", SIP_P, "192.0.2.10", SIP_UE);

	/* UE -> P-CSCF: SA and policy in I, no if_id */
	s = sa("192.0.2.10", "198.51.100.1", 0x2001, false, k_sa_out, 20, "hmac(sha1)", 96, e_sa_out, 0);
	s.has_sel = true;
	s.sel = up;
	TRY(xfrm_sa_add(I->xf, &s));
	TRY(xfrm_sa_add(C->xf, &s));

	/* P-CSCF -> UE: the SA in I carries the XFRM interface's if_id */
	s = sa("198.51.100.1", "192.0.2.10", 0x2002, false, k_sa_in, 20, "hmac(sha1)", 96, e_sa_in, IF_ID);
	s.has_sel = true;
	s.sel = down;
	TRY(xfrm_sa_add(I->xf, &s));
	s.if_id = 0;
	TRY(xfrm_sa_add(C->xf, &s));

	p = (struct xfrm_policy_spec){ .dir = XDIR_OUT, .sel = up, .priority = 1000 };
	p.tmpl_src = up.src;
	p.tmpl_dst = up.dst;
	TRY(xfrm_policy_add(I->xf, &p));

	/* inbound with a secpath: checked in H with the if_id */
	p = (struct xfrm_policy_spec){ .dir = XDIR_IN, .sel = down, .priority = 1000, .if_id = IF_ID };
	p.tmpl_src = down.src;
	p.tmpl_dst = down.dst;
	TRY(xfrm_policy_add(xf_h, &p));

	/* the same in I, without the if_id: only for a packet without a secpath,
	 * which cannot come over the tunnel (3b shows H's policy suffices) */
	p.if_id = 0;
	TRY(xfrm_policy_add(I->xf, &p));

	/* the P-CSCF's side */
	p = (struct xfrm_policy_spec){ .dir = XDIR_OUT, .sel = down, .priority = 1000 };
	p.tmpl_src = down.src;
	p.tmpl_dst = down.dst;
	TRY(xfrm_policy_add(C->xf, &p));
	p = (struct xfrm_policy_spec){ .dir = XDIR_IN, .sel = up, .priority = 1000 };
	p.tmpl_src = up.src;
	p.tmpl_dst = up.dst;
	TRY(xfrm_policy_add(C->xf, &p));
}

/* a child in nsfd's netns runs fn; returns its pid */
static pid_t
spawn_in(int nsfd, void (*fn)(void))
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

static void
echo_server(void)
{
	struct sockaddr_in me = { .sin_family = AF_INET, .sin_port = htons(SIP_P) }, peer;
	struct timeval tv = { .tv_sec = 6 };
	char buf[2048];
	socklen_t pl;
	ssize_t n;
	int s = socket(AF_INET, SOCK_DGRAM, 0);

	inet_pton(AF_INET, "198.51.100.1", &me.sin_addr);
	if (s < 0 || bind(s, (struct sockaddr *)&me, sizeof(me)) < 0)
		_exit(3);
	setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

	for (;;) {
		pl = sizeof(peer);
		n = recvfrom(s, buf + 5, sizeof(buf) - 5, 0, (struct sockaddr *)&peer, &pl);
		if (n < 0)
			_exit(0);
		memcpy(buf, "echo:", 5);
		sendto(s, buf, n + 5, 0, (struct sockaddr *)&peer, pl);
	}
}

/*
 * plain text from the P-CSCF's protected port to the UE's: a socket of its
 * own with a per-socket policy that bypasses C's sec-agree policy (as an
 * attacker on the path would send it)
 */
static void
spoof(void)
{
	struct sockaddr_in me = { .sin_family = AF_INET, .sin_port = htons(SIP_P) }, to = {
		.sin_family = AF_INET, .sin_port = htons(SIP_UE) };
	struct xfrm_userpolicy_info bypass = {
		.sel = { .family = AF_INET }, /* verify_newpolicy_info wants one */
		.dir = XFRM_POLICY_OUT, .action = XFRM_POLICY_ALLOW,
		.lft = { .soft_byte_limit = XFRM_INF, .hard_byte_limit = XFRM_INF,
		         .soft_packet_limit = XFRM_INF, .hard_packet_limit = XFRM_INF },
	};
	int s = socket(AF_INET, SOCK_DGRAM, 0);

	inet_pton(AF_INET, "198.51.100.1", &me.sin_addr);
	inet_pton(AF_INET, "192.0.2.10", &to.sin_addr);
	if (s < 0 || setsockopt(s, IPPROTO_IP, IP_XFRM_POLICY, &bypass, sizeof(bypass)) < 0 ||
	    bind(s, (struct sockaddr *)&me, sizeof(me)) < 0)
		_exit(3);
	if (sendto(s, "spoof", 5, 0, (struct sockaddr *)&to, sizeof(to)) != 5)
		_exit(4);
}

/* send from the line's socket, wait for the echo; returns bytes or -errno */
static int
ping_echo(int s, const char *what, char *out, size_t outlen)
{
	struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(SIP_P) };
	ssize_t n;

	inet_pton(AF_INET, "198.51.100.1", &to.sin_addr);
	if (sendto(s, what, strlen(what), 0, (struct sockaddr *)&to, sizeof(to)) < 0)
		return -errno;
	n = recv(s, out, outlen - 1, 0);
	if (n < 0)
		return -errno;
	out[n] = 0;
	return (int)n;
}

int
main(int argc, char **argv)
{
	struct ns P, C, I;
	struct sockaddr_in ue = { .sin_family = AF_INET, .sin_port = htons(SIP_UE) };
	struct timeval tv = { .tv_sec = 2 };
	char buf[256];
	pid_t echo, sp;
	int rt_h, xf_h, s, n, st;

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
		k_tun_out[i] = 0x11; k_tun_in[i] = 0x22; k_sa_out[i] = 0x33; k_sa_in[i] = 0x44;
	}
	for (size_t i = 0; i < sizeof(e_tun_out); i++) {
		e_tun_out[i] = 0xaa; e_tun_in[i] = 0xbb; e_sa_out[i] = 0xcc; e_sa_in[i] = 0xdd;
	}

	TRY(rt_h = nl_open(NETLINK_ROUTE));
	TRY(xf_h = nl_open(NETLINK_XFRM));
	TRY(rtnl_link_set(rt_h, idx(rt_h, "lo"), true, 0));

	ns_make(&P, "ims-test-epdg");
	ns_make(&C, "ims-test-pcscf");
	ns_make(&I, "ims-test-line");

	/* H <-> P */
	TRY(rtnl_veth_add(rt_h, "h0", "p0"));
	TRY(rtnl_link_set_netns(rt_h, idx(rt_h, "p0"), P.fd));
	addr(rt_h, "h0", "10.9.0.1", 24);
	TRY(rtnl_link_set(rt_h, idx(rt_h, "h0"), true, 0));
	addr(P.rt, "p0", "10.9.0.2", 24);
	TRY(rtnl_link_set(P.rt, idx(P.rt, "p0"), true, 0));

	/* P <-> C */
	TRY(rtnl_veth_add(P.rt, "p1", "c0"));
	TRY(rtnl_link_set_netns(P.rt, idx(P.rt, "c0"), C.fd));
	addr(P.rt, "p1", "10.8.0.1", 24);
	TRY(rtnl_link_set(P.rt, idx(P.rt, "p1"), true, 0));
	TRY(netns_sysctl(P.fd, "net/ipv4/ip_forward", "1"));
	route(P.rt, "198.51.100.1", 32, "10.8.0.2", NULL);
	route(P.rt, "192.0.2.10", 32, "10.9.0.1", NULL);
	addr(C.rt, "c0", "10.8.0.2", 24);
	TRY(rtnl_link_set(C.rt, idx(C.rt, "c0"), true, 0));
	addr(C.rt, "lo", "198.51.100.1", 32);
	route(C.rt, "0.0.0.0", 0, "10.8.0.1", NULL);

	/* the line: the XFRM interface made in H, moved to I */
	TRY(rtnl_xfrm_add(rt_h, "ims1", IF_ID, 0));
	TRY(rtnl_link_set_netns(rt_h, idx(rt_h, "ims1"), I.fd));
	TRY(rtnl_link_set(I.rt, idx(I.rt, "ims1"), true, 1280));
	addr(I.rt, "ims1", "192.0.2.10", 32);
	route(I.rt, "0.0.0.0", 0, NULL, "ims1");
	check(rtnl_link_index(rt_h, "ims1") == -ENODEV, "ims1 is gone from the host netns");

	tunnel(&P, xf_h);

	echo = spawn_in(C.fd, echo_server);
	usleep(200000);

	/* what Asterisk will get: a socket of the line's netns, used from H */
	TRY(s = netns_socket(I.fd, AF_INET, SOCK_DGRAM, 0));
	inet_pton(AF_INET, "192.0.2.10", &ue.sin_addr);
	if (bind(s, (struct sockaddr *)&ue, sizeof(ue)) < 0)
		die("bind 192.0.2.10:5060 in the line netns", -errno);
	setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

	n = ping_echo(s, "plain", buf, sizeof(buf));
	check(n > 0 && !strcmp(buf, "echo:plain"),
	      "1. tunnel: a line-netns socket used from the host reaches the P-CSCF (%s)",
	      n > 0 ? buf : strerror(-n));

	secagree(&I, &C, xf_h);
	n = ping_echo(s, "protected", buf, sizeof(buf));
	check(n > 0 && !strcmp(buf, "echo:protected"),
	      "2. sec-agree ESP nested in the tunnel, inbound policy in the host (%s)",
	      n > 0 ? buf : strerror(-n));

	/* the echo holds C's port 7777: end it first */
	kill(echo, SIGTERM);
	waitpid(echo, NULL, 0);

	sp = spawn_in(C.fd, spoof);
	waitpid(sp, &st, 0);
	check(WIFEXITED(st) && WEXITSTATUS(st) == 0, "3a. the spoofer sent its plain-text datagram (exit %d)",
	      WIFEXITED(st) ? WEXITSTATUS(st) : -1);
	n = recv(s, buf, sizeof(buf) - 1, 0);
	check(n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK),
	      "3. plain text to the protected port is dropped");

	/* Everything reaches ims1 through the tunnel, so it carries a secpath and
	 * is checked in H against the sec-agree policy with the if_id: that one
	 * is the guard, the policy in I is not needed for it. Proof: */
	{
		struct xfrm_sel_spec down = sel_host("198.51.100.1", SIP_P, "192.0.2.10", SIP_UE);

		TRY(xfrm_policy_del(I.xf, XDIR_IN, &down, 0));
		sp = spawn_in(C.fd, spoof);
		waitpid(sp, &st, 0);
		n = recv(s, buf, sizeof(buf) - 1, 0);
		check(n < 0, "3b. without the inbound policy in the line netns: still dropped (by H's)");

		TRY(xfrm_policy_del(xf_h, XDIR_IN, &down, IF_ID));
		sp = spawn_in(C.fd, spoof);
		waitpid(sp, &st, 0);
		n = recv(s, buf, sizeof(buf) - 1, 0);
		check(n == 5, "3c. without H's sec-agree inbound policy as well: plain text gets through");
	}

	netns_delete(nsdir, I.name);
	netns_delete(nsdir, C.name);
	netns_delete(nsdir, P.name);

	printf("%s\n", failures ? "FAILED" : "PASSED");
	return failures ? 1 : 0;
}
