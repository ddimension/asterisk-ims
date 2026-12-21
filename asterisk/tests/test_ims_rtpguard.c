/*
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * test_ims_rtpguard: guards what res_pjsip_ims' RTP socket swap (swap_rtp)
 * assumes of res_rtp_asterisk and chan_pjsip, against the Asterisk the
 * package is built for. Not installed; CI loads it into an Asterisk of its
 * own (.github/ci/rtp-guard.sh).
 *
 * `ims rtpguard swap`: an RTP instance of the "asterisk" engine with RTCP;
 * its RTP and RTCP sockets are replaced (dup2) by sockets in a netns of
 * their own, as res_pjsip_ims does with the line's netns. Then the remote
 * address is set (after the swap, as in a call), a frame written must
 * arrive at a peer in that netns (it does not exist in Asterisk's), a
 * packet from the peer must come out of ast_rtp_instance_read(), and
 * Asterisk's RTCP report must arrive at the peer's RTCP port (rtp.conf:
 * rtcpinterval = 500). The fd numbers must not change. Fails when Asterisk opens or replaces sockets
 * other than at instance creation, or stops using ast_rtp_instance_fd()'s.
 *
 * `ims rtpguard sip`: a session supplement at res_pjsip_ims' priority
 * records, for every outgoing request and response with SDP, whether every
 * audio stream has its RTP instance and both sockets then (the swap is done
 * there), and remembers each instance (with a reference) and the sockets
 * (device, inode) then behind its fds. `ims rtpguard sip` prints the counts
 * and how many remembered instances still have those sockets: CI places a
 * call from Asterisk to itself (offer in the INVITE, answer in the 200) and
 * asks during the call, after the answer, and once more after the hangup.
 */

#include <asterisk.h>

#include <errno.h>
#include <stdarg.h>
#include <fcntl.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <pjsip.h>
#include <pjsip_ua.h>

#include <asterisk/module.h>
#include <asterisk/cli.h>
#include <asterisk/rtp_engine.h>
#include <asterisk/sched.h>
#include <asterisk/format_cache.h>
#include <asterisk/frame.h>
#include <asterisk/res_pjsip.h>
#include <asterisk/res_pjsip_session.h>
#include <asterisk/stream.h>

/* ---- swap ---------------------------------------------------------------- */

struct ns_socks {
	int port;               /* in: the RTP port Asterisk bound */
	int rtp, rtcp, peer;    /* out: in the new netns, on 127.0.0.1 */
	int peer_rtcp;          /* out: the peer's RTCP port, 40001 */
	char err[128];
};

static int bind_lo(int port)
{
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) };
	int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);

	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (s < 0 || bind(s, (struct sockaddr *)&a, sizeof(a))) {
		if (s >= 0)
			close(s);
		return -1;
	}
	return s;
}

/* a thread of its own: unshare() moves only the calling thread */
static void *ns_thread(void *data)
{
	struct ns_socks *n = data;
	struct ifreq ifr = { .ifr_name = "lo" };
	int s;

	if (unshare(CLONE_NEWNET)) {
		snprintf(n->err, sizeof(n->err), "unshare(CLONE_NEWNET): %s", strerror(errno));
		return NULL;
	}
	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s < 0 || ioctl(s, SIOCGIFFLAGS, &ifr) < 0
	    || (ifr.ifr_flags |= IFF_UP, ioctl(s, SIOCSIFFLAGS, &ifr) < 0)) {
		snprintf(n->err, sizeof(n->err), "lo up: %s", strerror(errno));
		if (s >= 0)
			close(s);
		return NULL;
	}
	close(s);
	n->rtp = bind_lo(n->port);
	n->rtcp = bind_lo(n->port + 1);
	n->peer = bind_lo(40000);
	n->peer_rtcp = bind_lo(40001);
	if (n->rtp < 0 || n->rtcp < 0 || n->peer < 0 || n->peer_rtcp < 0)
		snprintf(n->err, sizeof(n->err), "bind in the netns: %s", strerror(errno));
	return NULL;
}

static int sock_port(int fd, char *addr, size_t alen)
{
	struct sockaddr_storage ss;
	socklen_t sl = sizeof(ss);

	if (getsockname(fd, (struct sockaddr *)&ss, &sl))
		return -1;
	if (ss.ss_family == AF_INET) {
		struct sockaddr_in *s4 = (struct sockaddr_in *)&ss;

		inet_ntop(AF_INET, &s4->sin_addr, addr, alen);
		return ntohs(s4->sin_port);
	}
	if (ss.ss_family == AF_INET6) {
		struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&ss;

		inet_ntop(AF_INET6, &s6->sin6_addr, addr, alen);
		return ntohs(s6->sin6_port);
	}
	return -1;
}

/* res_pjsip_ims' swap: dup2 over Asterisk's fd, non-blocking, CLOEXEC */
static int swap_fd(int nfd, int fd)
{
	int r;

	fcntl(nfd, F_SETFL, fcntl(nfd, F_GETFL) | O_NONBLOCK);
	r = dup2(nfd, fd);
	if (r >= 0)
		fcntl(fd, F_SETFD, FD_CLOEXEC);
	close(nfd);
	return r;
}

#define FAIL(...) do { ast_cli(a->fd, "FAIL " __VA_ARGS__); ast_cli(a->fd, "\n"); goto out; } while (0)

static char *cli_swap(struct ast_cli_entry *e, int cmd, struct ast_cli_args *a)
{
	struct ast_sched_context *sched = NULL;
	struct ast_rtp_instance *rtp = NULL;
	struct ast_sockaddr bind_any, remote;
	struct ns_socks n = { .rtp = -1, .rtcp = -1, .peer = -1, .peer_rtcp = -1 };
	pthread_t th;
	int fd0, fd1, port, i, got = 0;
	char addr[64];
	unsigned char pkt[12 + 160];
	struct ast_frame f = { .frametype = AST_FRAME_VOICE };
	unsigned char payload[160];

	switch (cmd) {
	case CLI_INIT:
		e->command = "ims rtpguard swap";
		e->usage = "Usage: ims rtpguard swap\n"
			"       The RTP socket swap of res_pjsip_ims against this Asterisk.\n";
		return NULL;
	case CLI_GENERATE:
		return NULL;
	}

	if (!(sched = ast_sched_context_create()) || ast_sched_start_thread(sched))
		FAIL("no scheduler");
	ast_sockaddr_parse(&bind_any, "0.0.0.0", PARSE_PORT_FORBID);
	if (!(rtp = ast_rtp_instance_new("asterisk", sched, &bind_any, NULL)))
		FAIL("ast_rtp_instance_new(\"asterisk\")");
	/* RTCP, not muxed: res_rtp_asterisk opens its socket here */
	ast_rtp_instance_set_prop(rtp, AST_RTP_PROPERTY_RTCP, AST_RTP_INSTANCE_RTCP_STANDARD);
	ast_rtp_codecs_payloads_set_m_type(ast_rtp_instance_get_codecs(rtp), rtp, 8);

	/* 1. the sockets exist right after creation */
	fd0 = ast_rtp_instance_fd(rtp, 0);
	fd1 = ast_rtp_instance_fd(rtp, 1);
	if (fd0 < 0)
		FAIL("no RTP socket after ast_rtp_instance_new (fd %d)", fd0);
	if (fd1 < 0 || fd1 == fd0)
		FAIL("no RTCP socket of its own after the RTCP property (fd %d, RTP %d)", fd1, fd0);
	port = sock_port(fd0, addr, sizeof(addr));
	if (port <= 0)
		FAIL("RTP socket not bound");
	if (sock_port(fd1, addr, sizeof(addr)) != port + 1)
		FAIL("RTCP not on RTP's port + 1 (%d)", port);
	ast_cli(a->fd, "ok   RTP fd %d, RTCP fd %d, port %d\n", fd0, fd1, port);

	/* 2. swap both for sockets in a netns of their own */
	n.port = port;
	if (pthread_create(&th, NULL, ns_thread, &n) || pthread_join(th, NULL))
		FAIL("thread");
	if (n.err[0])
		FAIL("%s", n.err);
	/* swap_fd closes the netns socket either way */
	i = swap_fd(n.rtp, fd0);
	n.rtp = -1;
	if (i < 0)
		FAIL("dup2 RTP: %s", strerror(errno));
	i = swap_fd(n.rtcp, fd1);
	n.rtcp = -1;
	if (i < 0)
		FAIL("dup2 RTCP: %s", strerror(errno));
	ast_sockaddr_parse(&remote, "127.0.0.1", PARSE_PORT_FORBID);
	ast_sockaddr_set_port(&remote, port);
	ast_rtp_instance_set_local_address(rtp, &remote);

	/* 3. the remote after the swap (the answer's SDP); the fds stay */
	ast_sockaddr_set_port(&remote, 40000);
	ast_rtp_instance_set_remote_address(rtp, &remote);
	if (ast_rtp_instance_fd(rtp, 0) != fd0 || ast_rtp_instance_fd(rtp, 1) != fd1)
		FAIL("fds changed after the remote address: RTP %d, RTCP %d",
			ast_rtp_instance_fd(rtp, 0), ast_rtp_instance_fd(rtp, 1));
	if (sock_port(fd0, addr, sizeof(addr)) != port || strcmp(addr, "127.0.0.1"))
		FAIL("RTP socket replaced after the remote address (%s:%d)", addr, sock_port(fd0, addr, sizeof(addr)));
	ast_cli(a->fd, "ok   swapped; fds kept after the remote address\n");

	/* 4. a frame written goes out of the netns socket */
	memset(payload, 0xd5, sizeof(payload));
	f.subclass.format = ast_format_alaw;
	f.data.ptr = payload;
	f.datalen = sizeof(payload);
	f.samples = 160;
	f.src = "rtpguard";
	for (i = 0; i < 5 && !got; i++) {
		struct pollfd p = { .fd = n.peer, .events = POLLIN };

		if (ast_rtp_instance_write(rtp, &f))
			FAIL("ast_rtp_instance_write");
		if (poll(&p, 1, 200) == 1) {
			ssize_t r = recv(n.peer, pkt, sizeof(pkt), 0);

			if (r >= 12 && (pkt[1] & 0x7f) == 8)
				got = 1;
		}
	}
	if (!got)
		FAIL("the written frame did not leave through the netns socket");
	ast_cli(a->fd, "ok   write: RTP out of the netns socket\n");

	/* 5. a packet to the netns socket comes out of ast_rtp_instance_read */
	got = 0;
	for (i = 0; i < 20 && !got; i++) {
		struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(port) };
		struct pollfd p = { .fd = fd0, .events = POLLIN };

		to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		memset(pkt, 0xd5, sizeof(pkt));
		pkt[0] = 0x80;
		pkt[1] = 8;
		pkt[2] = 0; pkt[3] = i + 1;                          /* seq */
		pkt[4] = 0; pkt[5] = 0; pkt[6] = (160 * (i + 1)) >> 8; pkt[7] = (160 * (i + 1)) & 0xff;
		pkt[8] = 0x12; pkt[9] = 0x34; pkt[10] = 0x56; pkt[11] = 0x78;  /* SSRC */
		sendto(n.peer, pkt, sizeof(pkt), 0, (struct sockaddr *)&to, sizeof(to));
		if (poll(&p, 1, 200) == 1) {
			struct ast_frame *r = ast_rtp_instance_read(rtp, 0);

			if (r && r->frametype == AST_FRAME_VOICE && r->datalen == 160)
				got = 1;
			if (r)
				ast_frfree(r);
		}
	}
	if (!got)
		FAIL("no voice frame read from the netns socket");
	ast_cli(a->fd, "ok   read: RTP in through the netns socket\n");

	/* 6. RTCP goes out of the swapped RTCP socket: the report is scheduled
	 * with the first frame written, every rtcpinterval (500 ms in CI) */
	got = 0;
	for (i = 0; i < 30 && !got; i++) {
		struct pollfd p = { .fd = n.peer_rtcp, .events = POLLIN };

		if (poll(&p, 1, 100) == 1) {
			ssize_t r = recv(n.peer_rtcp, pkt, sizeof(pkt), 0);

			/* SR 200 or RR 201, from the netns' RTCP port */
			if (r >= 8 && (pkt[0] & 0xc0) == 0x80 && (pkt[1] == 200 || pkt[1] == 201))
				got = 1;
		}
	}
	if (!got)
		FAIL("no RTCP report out of the netns RTCP socket within 3 s");
	ast_cli(a->fd, "ok   RTCP out of the netns RTCP socket\n");
	ast_cli(a->fd, "PASS swap\n");

out:
	if (n.rtp >= 0)
		close(n.rtp);
	if (n.rtcp >= 0)
		close(n.rtcp);
	if (n.peer >= 0)
		close(n.peer);
	if (n.peer_rtcp >= 0)
		close(n.peer_rtcp);
	if (rtp) {
		/* cancels the RTCP schedule, which holds a reference */
		ast_rtp_instance_stop(rtp);
		ast_rtp_instance_destroy(rtp);
	}
	if (sched)
		ast_sched_context_destroy(sched);
	return CLI_SUCCESS;
}

/* ---- the RTP instances when the SDP goes out --------------------------- */

static int sip_sdp, sip_bad;
static char sip_why[256];

/* the RTP instances whose SDP went out, with a reference (so their address
 * is not reused), and the sockets (device, inode) then behind their fds */
struct seen {
	struct ast_rtp_instance *rtp;
	dev_t dev[2];
	ino_t ino[2];
};
static struct seen seen[16];
static int seen_n;
/* seen[], sip_sdp, sip_bad, sip_why: the sessions' serializers run at once */
AST_MUTEX_DEFINE_STATIC(seen_lock);

static void bad(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void bad(const char *fmt, ...)
{
	va_list ap;

	/* seen_lock held */
	sip_bad++;
	va_start(ap, fmt);
	vsnprintf(sip_why, sizeof(sip_why), fmt, ap);
	va_end(ap);
}

static int fd_id(int fd, dev_t *dev, ino_t *ino)
{
	struct stat st;

	if (fd < 0 || fstat(fd, &st))
		return -1;
	*dev = st.st_dev;
	*ino = st.st_ino;
	return 0;
}

/* seen_lock held */
static void remember(struct ast_rtp_instance *rtp, const char *what)
{
	struct seen e = { .rtp = rtp };
	int i, k;

	for (k = 0; k < 2; k++)
		if (fd_id(ast_rtp_instance_fd(rtp, k), &e.dev[k], &e.ino[k])) {
			bad("%s: fstat of the %s fd failed", what, k ? "RTCP" : "RTP");
			return;
		}
	for (i = 0; i < seen_n && seen[i].rtp != rtp; i++)
		;
	if (i == seen_n) {
		if (i == (int)ARRAY_LEN(seen))
			return;
		ao2_ref(rtp, +1);
		seen_n++;
	}
	/* a second SDP of the same instance (the reference is kept) */
	seen[i] = e;
}

/* seen_lock held */
static void check_state(struct ast_sip_session_media_state *ms, const char *what, int *audio)
{
	size_t i;

	if (!ms)
		return;
	for (i = 0; i < AST_VECTOR_SIZE(&ms->sessions); i++) {
		struct ast_sip_session_media *sm = AST_VECTOR_GET(&ms->sessions, i);

		if (!sm || sm->type != AST_MEDIA_TYPE_AUDIO)
			continue;
		(*audio)++;
		if (!sm->rtp)
			bad("%s: audio stream without RTP instance", what);
		else if (ast_rtp_instance_fd(sm->rtp, 0) < 0 || ast_rtp_instance_fd(sm->rtp, 1) < 0)
			bad("%s: RTP fd %d, RTCP fd %d", what,
				ast_rtp_instance_fd(sm->rtp, 0), ast_rtp_instance_fd(sm->rtp, 1));
		else
			remember(sm->rtp, what);
	}
}

static void sdp_out(struct ast_sip_session *session, pjsip_tx_data *tdata)
{
	int audio = 0;
	const char *what = tdata->msg->type == PJSIP_REQUEST_MSG ? "offer (request)" : "answer (response)";

	if (!tdata->msg->body)
		return;
	ast_mutex_lock(&seen_lock);
	sip_sdp++;
	check_state(session->pending_media_state, what, &audio);
	check_state(session->active_media_state, what, &audio);
	if (!audio)
		bad("%s: SDP but no audio stream in the session", what);
	ast_mutex_unlock(&seen_lock);
}

static void sdp_out_req(struct ast_sip_session *session, pjsip_tx_data *tdata)
{
	sdp_out(session, tdata);
}

static struct ast_sip_session_supplement guard_supplement = {
	.priority = AST_SIP_SUPPLEMENT_PRIORITY_LAST,   /* res_pjsip_ims' */
	.outgoing_request = sdp_out_req,
	.outgoing_response = sdp_out,
};

/* every instance remembered: does it still have the sockets it had when
 * its SDP went out? CI asks during the call, after the answer */
static char *cli_sip(struct ast_cli_entry *e, int cmd, struct ast_cli_args *a)
{
	dev_t dev;
	ino_t ino;
	int i, k, kept = 0;

	switch (cmd) {
	case CLI_INIT:
		e->command = "ims rtpguard sip";
		e->usage = "Usage: ims rtpguard sip\n"
			"       Outgoing SDP seen, whether RTP was set up by then, and how many\n"
			"       RTP instances still have the sockets they had then.\n";
		return NULL;
	case CLI_GENERATE:
		return NULL;
	}
	ast_mutex_lock(&seen_lock);
	for (i = 0; i < seen_n; i++) {
		for (k = 0; k < 2; k++)
			if (fd_id(ast_rtp_instance_fd(seen[i].rtp, k), &dev, &ino)
			    || dev != seen[i].dev[k] || ino != seen[i].ino[k])
				break;
		if (k == 2)
			kept++;
		else
			bad("%s socket of an RTP instance reopened since its SDP went out",
				k ? "RTCP" : "RTP");
	}
	ast_cli(a->fd, "sdp %d bad %d kept %d%s%s\n", sip_sdp, sip_bad, kept,
		sip_bad ? " " : "", sip_bad ? sip_why : "");
	ast_mutex_unlock(&seen_lock);
	return CLI_SUCCESS;
}

static struct ast_cli_entry cli[] = {
	AST_CLI_DEFINE(cli_swap, "RTP socket swap against this Asterisk"),
	AST_CLI_DEFINE(cli_sip, "RTP set up when the SDP goes out"),
};

static int load_module(void)
{
	ast_sip_session_register_supplement(&guard_supplement);
	ast_cli_register_multiple(cli, ARRAY_LEN(cli));
	return AST_MODULE_LOAD_SUCCESS;
}

static int unload_module(void)
{
	int i;

	ast_cli_unregister_multiple(cli, ARRAY_LEN(cli));
	ast_sip_session_unregister_supplement(&guard_supplement);
	ast_mutex_lock(&seen_lock);
	for (i = 0; i < seen_n; i++)
		ao2_ref(seen[i].rtp, -1);
	seen_n = 0;
	ast_mutex_unlock(&seen_lock);
	return 0;
}

AST_MODULE_INFO(ASTERISK_GPL_KEY, AST_MODFLAG_DEFAULT, "IMS RTP swap guard (CI only)",
	.support_level = AST_MODULE_SUPPORT_EXTENDED,
	.load = load_module,
	.unload = unload_module,
	.requires = "res_pjsip,res_pjsip_session,res_rtp_asterisk",
);
