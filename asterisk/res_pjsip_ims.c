/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 André Valentin <avalentin@marcant.net> */
/*
 * res_pjsip_ims: the SIM's number as an Asterisk line, over VoWiFi.
 *
 * ims-netd (this repository) owns the tunnel to the ePDG, the line's
 * network namespace, the card and the sec-agree SAs; this module is the
 * SIP side of the IMS UE (TS 24.229, TS 33.203, RFC 3310, RFC 3329):
 *
 *  - the line's sockets come from ims-netd (made in the line's netns,
 *    passed over SCM_RIGHTS): UDP port_uc (two, alternating per
 *    refresh, TS 33.203 7.4) and port_us, the TCP listener on port_us
 *    (pjproject patch 9998 of asterisk-debian: sock_create());
 *  - REGISTER with IMS-AKA and sec-agree, refreshed before expiry, and
 *    the reg event (RFC 3680) for network-initiated de-registration;
 *  - the line's PJSIP endpoint: its requests go U:port_uc -> P:port_ps
 *    with the IMS headers (Security-Verify, P-Access-Network-Info, the
 *    preloaded Route), the Contact is U:port_us with +sip.instance and
 *    the MMTel ICSI;
 *  - every response we send on U:port_us also goes U:port_uc -> P:port_ps
 *    over UDP: Vodafone DE's P-CSCF acts only on responses on that pair
 *    (wwand-ims research, 2026-11-14);
 *  - RTP: when a session's SDP goes out, each RTP/RTCP socket of
 *    res_rtp_asterisk is replaced (dup2) by one made in the line's netns,
 *    bound to the inner address and the same port; the SDP carries the
 *    inner address.
 *
 * The logic follows wwand-ims (ue/reg.uc, ue/call.uc, sipd/line_ue.uc),
 * measured there on Telekom DE and Vodafone DE.
 */

/*** MODULEINFO
	<depend>pjproject</depend>
	<depend>res_pjsip</depend>
	<depend>res_pjsip_session</depend>
	<support_level>extended</support_level>
 ***/

#include "asterisk.h"

#include <pjsip.h>
#include <pjsip_ua.h>
#include <pjlib.h>

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "asterisk/module.h"
#include "asterisk/res_pjsip.h"
#include "asterisk/res_pjsip_session.h"
#include "asterisk/config.h"
#include "asterisk/cli.h"
#include "asterisk/md5.h"
#include "asterisk/utils.h"
#include "asterisk/lock.h"
#include "asterisk/strings.h"
#include "asterisk/rtp_engine.h"
#include "asterisk/manager.h"
#include "asterisk/sorcery.h"
#include "asterisk/callerid.h"

#define CONFIG_FILE "res_pjsip_ims.conf"
#define CTL_DEFAULT "/run/ims-netd/ctl"
#define CTL_MSG_MAX 16384
#define MAX_LINES 8

#define MMTEL_URN "urn:urn-7:3gpp-service.ims.icsi.mmtel"
#define MMTEL "urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel"
#define ALLOW "INVITE, ACK, CANCEL, BYE, UPDATE, PRACK, MESSAGE, OPTIONS, NOTIFY, REFER, INFO"
/* Security-Verify must repeat Security-Server exactly (RFC 3329 2.3.1) */
#define SEC_MAX 4096

static const char *const ALGS[] = { "hmac-sha-1-96", "hmac-md5-96" };
static const char *const EALGS[] = { "null", "aes-cbc", "des-ede3-cbc" };

/* ---- the carrier options, in layers (docs/plan.md 4) ----------------------
 * Lowest first: the built-in default (or what the IMSI gives), the line's
 * section, then each [name] with type = sim whose imsi or iccid prefix
 * matches the card (file order, the later wins). `ims show config` gives
 * each value with its layer. The line-only keys (endpoint, exten, ports)
 * are not among them. */
enum { O_PANI, O_UA, O_EXPIRES, O_CC, O_ALGS, O_EALGS, O_T1, O_T2, O_REGEVENT, O_PRECOND, O_COUNT };

static const struct {
	const char *name, *def;
} OPTS[O_COUNT] = {
	[O_PANI] = { "pani", "IEEE-802.11" },
	[O_UA] = { "user_agent", "asterisk-ims" },
	[O_EXPIRES] = { "expires", "600000" },
	[O_CC] = { "country_code", "" },
	[O_ALGS] = { "sec_algs", "hmac-sha-1-96,hmac-md5-96" },
	[O_EALGS] = { "sec_ealgs", "null,aes-cbc,des-ede3-cbc" },
	[O_T1] = { "t1", "500" },
	[O_T2] = { "t2", "4000" },
	[O_REGEVENT] = { "reg_event", "yes" },
	[O_PRECOND] = { "preconditions", "yes" },
};

#define MAX_SIMS 32
struct sim_ov {
	char name[64];
	char imsi[20], iccid[24];     /* prefixes; empty: not matched on */
	struct ast_variable *vars;
};
static struct sim_ov sims[MAX_SIMS];
static int nsims;

/* ---- configuration and state ------------------------------------------- */

enum line_state {
	LS_DOWN,          /* nothing yet / after a failure, waiting to retry */
	LS_TUNNEL,        /* waiting for ims-netd's tunnel */
	LS_REGISTERING,
	LS_REGISTERED,
	LS_STOPPED,
};

static const char *state_name(enum line_state s)
{
	switch (s) {
	case LS_DOWN: return "down";
	case LS_TUNNEL: return "waiting for tunnel";
	case LS_REGISTERING: return "registering";
	case LS_REGISTERED: return "registered";
	case LS_STOPPED: return "stopped";
	}
	return "?";
}

/* one set of sec-agree SAs (ims-netd slot) with its client socket */
struct sa_slot {
	int reserved;                 /* sa-reserve done */
	int applied;                  /* sa-apply done */
	unsigned spi_uc, spi_us;
	int port_uc;
	int port_pc, port_ps;
	char server[SEC_MAX];         /* Security-Server as received (Security-Verify) */
	pjsip_transport *tp_uc;       /* UDP port_uc, socket owned by pjsip */
	int fd_uc;
	int sessions;                 /* sessions whose dialog uses tp_uc */
	unsigned gen;                 /* bumped by every slot_open: sessions of an
	                               * earlier opening do not count down */
};

/* what a response to one of our raw requests carried */
struct resp {
	int code;
	char reason[64];
	int chal;                     /* WWW-Authenticate Digest present */
	char nonce[256], realm[128], algorithm[32], qop[64], opaque[128];
	char server[SEC_MAX];         /* Security-Server, joined */
	int server_cut;               /* it did not fit */
	char pau[1024];               /* P-Associated-URI, joined */
	char sroute[1024];            /* Service-Route, joined */
	char to_tag[64];
	int expires;                  /* our contact's, -1 if none */
	int retry_after;              /* Retry-After seconds, 0 if none */
};

struct ims_line {
	/* configuration */
	char name[32];                /* ims-netd's line */
	char endpoint[80];            /* the PJSIP endpoint */
	char exten[64];               /* EXTEN of incoming calls; empty: the number */
	char cc[8];                   /* country code for national numbers */
	char pani[128];
	char user_agent[80];
	int port_us, port_uc[2];
	int req_expires;              /* the Expires we ask for */
	int algs[4], nalgs, ealgs[4], nealgs;   /* sec-agree, offered in order */
	int t1, t2;                   /* SIP timers, ms */
	int reg_event, precond;
	char opt[O_COUNT][160];       /* the effective values ... */
	char origin[O_COUNT][80];     /* ... and their layer */
	struct ast_variable *vars;    /* the line's section */
	char iccid[24];

	/* thread */
	pthread_t thread;
	int stop;
	ast_mutex_t lock;
	ast_cond_t cond;

	/* everything below under lock */
	enum line_state state;
	char detail[160];
	int af;                       /* AF_INET or AF_INET6 */
	char inner[64], pcscf[64];
	char imsi[20], domain[96], impi[128], impu_tmp[160], instance[80];

	char impu[160];               /* the first sip: P-Associated-URI */
	char number[40];              /* +49..., from the tel: or sip: PAU */
	char service_route[1024];
	int expires;
	time_t registered_at;

	pjsip_transport *tp_us;
	int fd_us;
	pjsip_tpfactory *tcp;
	struct sa_slot sa[2];
	int cur;                      /* the registered slot, -1 none */

	/* the raw request in flight (REGISTER, SUBSCRIBE) */
	char call_id[64], from_tag[24];
	unsigned cseq;
	char sub_call_id[64], sub_from_tag[24];
	unsigned sub_cseq;
	time_t sub_until;             /* the subscription ends (0: none) */
	int sub_slot;                 /* the slot it was made in */
	char wait_branch[48];
	int got;
	struct resp resp;

	int rereg;                    /* network asked for a new registration */
	int wake;                     /* the timing changed: line_sleep returns */
	int reg_fail;                 /* why do_register failed: REGF_* */
	int pcscf_ix, n_pcscf;        /* the P-CSCF in use of the tunnel's list */
	int nc;
	unsigned char res[16];
	size_t res_len;
	char chal_nonce[256], chal_realm[128], chal_opaque[128], chal_qop[64];
};

static char ctl_path[108] = CTL_DEFAULT;
static struct ims_line *lines[MAX_LINES];
static int nlines;
static ast_rwlock_t lines_lock;

static struct ims_line *line_by_endpoint(const char *id)
{
	int i;

	for (i = 0; i < nlines; i++)
		if (!strcmp(lines[i]->endpoint, id))
			return lines[i];
	return NULL;
}

/* the line a transport belongs to, and which of its sockets it is:
 * 0/1 = port_uc of that slot, 2 = port_us (UDP), 3 = TCP on port_us */
static struct ims_line *line_by_transport(const pjsip_transport *tp, int *which)
{
	int i, s;

	if (!tp)
		return NULL;
	for (i = 0; i < nlines; i++) {
		struct ims_line *l = lines[i];

		for (s = 0; s < 2; s++)
			if (l->sa[s].tp_uc == tp) {
				*which = s;
				return l;
			}
		if (l->tp_us == tp) {
			*which = 2;
			return l;
		}
		if (l->tcp && tp->factory == l->tcp) {
			*which = 3;
			return l;
		}
	}
	return NULL;
}

#define LOG(level, l, fmt, ...) ast_log(level, "[%s] " fmt "\n", (l)->name, ##__VA_ARGS__)

static void set_detail(struct ims_line *l, enum line_state st, const char *fmt, ...)
	__attribute__((format(printf, 3, 4)));
static void set_detail(struct ims_line *l, enum line_state st, const char *fmt, ...)
{
	va_list ap;

	ast_mutex_lock(&l->lock);
	l->state = st;
	va_start(ap, fmt);
	vsnprintf(l->detail, sizeof(l->detail), fmt, ap);
	va_end(ap);
	ast_mutex_unlock(&l->lock);
}

/* ---- ims-netd's control socket ------------------------------------------ */

/* one request, one answer (ctl.h); *fd gets an attached socket or -1.
 * Returns 0 for an answer that is not "ERR", 1 for ERR, -1 when ims-netd
 * cannot be reached. */
static int ctl_call(const char *req, char *ans, size_t anslen, int *fd, int timeout_s)
{
	struct sockaddr_un sa = { .sun_family = AF_UNIX };
	struct timeval tv = { .tv_sec = timeout_s };
	char cbuf[CMSG_SPACE(sizeof(int))];
	struct iovec iov = { .iov_base = ans, .iov_len = anslen - 1 };
	struct msghdr mh = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = cbuf,
		.msg_controllen = sizeof(cbuf) };
	struct cmsghdr *c;
	ssize_t n;
	int s, got = -1;

	if (fd)
		*fd = -1;
	ans[0] = '\0';
	s = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
	if (s < 0)
		return -1;
	ast_copy_string(sa.sun_path, ctl_path, sizeof(sa.sun_path));
	setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
	if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) < 0
	    || send(s, req, strlen(req), MSG_NOSIGNAL) < 0) {
		close(s);
		return -1;
	}
	n = recvmsg(s, &mh, MSG_CMSG_CLOEXEC);
	close(s);
	if (n <= 0)
		return -1;
	ans[n] = '\0';
	for (c = CMSG_FIRSTHDR(&mh); c; c = CMSG_NXTHDR(&mh, c))
		if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS
		    && c->cmsg_len >= CMSG_LEN(sizeof(int)))
			memcpy(&got, CMSG_DATA(c), sizeof(int));
	if (!strncmp(ans, "ERR", 3)) {
		if (got >= 0)
			close(got);
		return 1;
	}
	if (fd)
		*fd = got;
	else if (got >= 0)
		close(got);
	return 0;
}

/* key=value out of a status/identity line; values may be "quoted" */
static int kv(const char *text, const char *key, char *out, size_t len)
{
	size_t kl = strlen(key);
	const char *p = text;

	out[0] = '\0';
	while ((p = strstr(p, key))) {
		if ((p == text || p[-1] == ' ' || p[-1] == '\n') && p[kl] == '=') {
			const char *v = p + kl + 1, *e;

			if (*v == '"') {
				v++;
				e = strchr(v, '"');
			} else {
				e = v + strcspn(v, " \n");
			}
			if (!e)
				e = v + strlen(v);
			snprintf(out, len, "%.*s", (int)(e - v), v);
			return 0;
		}
		p += kl;
	}
	return -1;
}

/* a socket of the line's netns, bound to its inner address and port */
static int netd_socket(struct ims_line *l, const char *kind, int port)
{
	char req[128], ans[256];
	int fd, r;

	snprintf(req, sizeof(req), "socket %s %s %d %d", l->name, kind,
		l->af == AF_INET6 ? 6 : 4, port);
	r = ctl_call(req, ans, sizeof(ans), &fd, 5);
	if (r || fd < 0) {
		LOG(LOG_WARNING, l, "ims-netd %s %d: %s", kind, port, r < 0 ? "unreachable" : ans);
		if (fd >= 0)
			close(fd);
		return -1;
	}
	return fd;
}

/* ---- small SIP text helpers ---------------------------------------------- */

static void hostport(const char *addr, int port, char *out, size_t len)
{
	if (strchr(addr, ':'))
		snprintf(out, len, "[%s]:%d", addr, port);
	else
		snprintf(out, len, "%s:%d", addr, port);
}

static void rnd_hex(char *out, size_t bytes)
{
	size_t i;

	for (i = 0; i < bytes; i++)
		sprintf(out + 2 * i, "%02lx", ast_random() & 0xff);
}

static void md5_hex(const unsigned char *const *parts, const size_t *lens, int n, char out[33])
{
	struct MD5Context c;
	unsigned char d[16];
	int i;

	MD5Init(&c);
	for (i = 0; i < n; i++)
		MD5Update(&c, parts[i], lens[i]);
	MD5Final(d, &c);
	for (i = 0; i < 16; i++)
		sprintf(out + 2 * i, "%02x", d[i]);
}

static void md5_str(char out[33], const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void md5_str(char out[33], const char *fmt, ...)
{
	char buf[1024];
	const unsigned char *p[1] = { (unsigned char *)buf };
	size_t len[1];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	len[0] = strlen(buf);
	md5_hex(p, len, 1, out);
}

/* a printed header's value (everything after "Name: ") */
static void hdr_value(pjsip_hdr *h, char *out, size_t len)
{
	char buf[SEC_MAX + 64];
	int n = pjsip_hdr_print_on(h, buf, sizeof(buf) - 1);
	char *v;

	out[0] = '\0';
	if (n <= 0)
		return;
	buf[n] = '\0';
	v = strchr(buf, ':');
	if (!v)
		return;
	v++;
	while (*v == ' ')
		v++;
	ast_copy_string(out, v, len);
}

/* all headers of a name, values joined with ", "; -1: cut (or a header
 * pjsip could not print) */
static int hdr_join(pjsip_msg *msg, const char *name, char *out, size_t len)
{
	pj_str_t n = pj_str((char *)name);
	pjsip_hdr *h = NULL;
	char v[SEC_MAX];
	size_t o = 0;

	out[0] = '\0';
	while ((h = pjsip_msg_find_hdr_by_name(msg, &n, h ? h->next : NULL))) {
		hdr_value(h, v, sizeof(v));
		if (!*v || strlen(v) >= sizeof(v) - 1)
			return -1;
		o += snprintf(out + o, o < len ? len - o : 0, "%s%s", o ? ", " : "", v);
		if (o >= len)
			return -1;
	}
	return 0;
}

static void pjstr_copy(char *out, size_t len, const pj_str_t *s)
{
	snprintf(out, len, "%.*s", (int)s->slen, s->ptr);
}

/* ---- Security-Server (RFC 3329) ----------------------------------------- */

struct sec_entry {
	char alg[24], ealg[24];
	unsigned spi_c, spi_s;
	int port_c, port_s;
	double q;
};

/* whether a is among what the line offers (indices into list) */
static int alg_offered(const char *a, const char *const *list, const int *ix, int n)
{
	int i;

	for (i = 0; i < n; i++)
		if (!strcasecmp(a, list[ix[i]]))
			return 1;
	return 0;
}

/* the best acceptable ipsec-3gpp entry */
static int sec_choose(const struct ims_line *l, const char *raw, struct sec_entry *best)
{
	char *copy = ast_strdupa(raw), *e, *save = NULL;
	int found = 0;

	for (e = strtok_r(copy, ",", &save); e; e = strtok_r(NULL, ",", &save)) {
		struct sec_entry x = { .ealg = "null" };
		char *p, *s2 = NULL, *mech;
		int have = 0, bad = 0;

		mech = strtok_r(e, ";", &s2);
		if (!mech || strcasecmp(ast_strip(mech), "ipsec-3gpp"))
			continue;
		while ((p = strtok_r(NULL, ";", &s2))) {
			char *v = strchr(p, '=');

			if (!v)
				continue;
			*v++ = '\0';
			p = ast_strip(p);
			v = ast_strip(v);
			if (!strcasecmp(p, "alg"))
				ast_copy_string(x.alg, v, sizeof(x.alg));
			else if (!strcasecmp(p, "ealg"))
				ast_copy_string(x.ealg, v, sizeof(x.ealg));
			else if (!strcasecmp(p, "spi-c"))
				x.spi_c = strtoul(v, NULL, 10), have |= 1;
			else if (!strcasecmp(p, "spi-s"))
				x.spi_s = strtoul(v, NULL, 10), have |= 2;
			else if (!strcasecmp(p, "port-c"))
				x.port_c = atoi(v), have |= 4;
			else if (!strcasecmp(p, "port-s"))
				x.port_s = atoi(v), have |= 8;
			else if (!strcasecmp(p, "q"))
				x.q = atof(v);
			else if (!strcasecmp(p, "prot") && strcasecmp(v, "esp"))
				bad = 1;
			else if (!strcasecmp(p, "mod") && strcasecmp(v, "trans"))
				bad = 1;
		}
		if (bad || have != 15 || !x.spi_c || !x.spi_s || x.port_c == x.port_s
		    || !alg_offered(x.alg, ALGS, l->algs, l->nalgs)
		    || !alg_offered(x.ealg, EALGS, l->ealgs, l->nealgs))
			continue;
		if (!found || x.q > best->q) {
			*best = x;
			found = 1;
		}
	}
	return found ? 0 : -1;
}

/* ---- number handling ----------------------------------------------------- */

static const char *const EMERGENCY[] = { "112", "110", "911", "999", "000", "08", "118" };

static int is_emergency(const char *n)
{
	size_t i;

	for (i = 0; i < ARRAY_LEN(EMERGENCY); i++)
		if (!strcmp(n, EMERGENCY[i]))
			return 1;
	return 0;
}

static int to_e164(const struct ims_line *l, const char *in, char *out, size_t len);

/* an emergency number however it is written: 1-1-2, 112#, +49112, 0049112 */
static int is_emergency_dialled(const struct ims_line *l, const char *dialled)
{
	char e[64];
	const char *rest;
	size_t cl = strlen(l->cc);

	to_e164(l, dialled, e, sizeof(e));
	rest = e;
	if (*rest == '+') {
		rest++;
		if (cl && !strncmp(rest, l->cc, cl) && is_emergency(rest + cl))
			return 1;
	}
	{
		char d[64];
		size_t o = 0;

		for (; *rest && o + 1 < sizeof(d); rest++)
			if (isdigit((unsigned char)*rest))
				d[o++] = *rest;
		d[o] = '\0';
		return is_emergency(d);
	}
}

/* the dialled string as E.164 (+...) when it can be; 0 = E.164, 1 = other */
static int to_e164(const struct ims_line *l, const char *in, char *out, size_t len)
{
	char d[64];
	size_t o = 0;

	for (; *in && o + 1 < sizeof(d); in++)
		if (isdigit((unsigned char)*in) || (*in == '+' && !o) || *in == '*' || *in == '#')
			d[o++] = *in;
	d[o] = '\0';
	if (d[0] == '+')
		ast_copy_string(out, d, len);
	else if (!strncmp(d, "00", 2))
		snprintf(out, len, "+%s", d + 2);
	else if (d[0] == '0' && !ast_strlen_zero(l->cc)) {
		/* a number that does not fit is cut: it is invalid anyway */
		if (snprintf(out, len, "+%.7s%.56s", l->cc, d + 1) >= (int)len)
			return 1;
	}
	else {
		ast_copy_string(out, d, len);
		return 1;
	}
	return 0;
}

/* country code from the MCC, for the few networks this is known to run on */
static void cc_from_mcc(const char *imsi, char *cc, size_t len)
{
	static const struct { const char *mcc, *cc; } t[] = {
		{ "262", "49" }, { "232", "43" }, { "228", "41" }, { "204", "31" },
		{ "208", "33" }, { "234", "44" }, { "235", "44" }, { "222", "39" },
		{ "214", "34" }, { "206", "32" }, { "270", "352" }, { "310", "1" },
	};
	size_t i;

	for (i = 0; i < ARRAY_LEN(t); i++)
		if (!strncmp(imsi, t[i].mcc, 3)) {
			ast_copy_string(cc, t[i].cc, len);
			return;
		}
}

/* ---- raw requests (REGISTER, SUBSCRIBE) over the line's UDP sockets ------- */

/* send buf from fd to the P-CSCF, retransmit (RFC 3261 17.1.2.2) until
 * on_rx_response() fills l->resp with a final response. 0 = answered. */
/* limit_ms: how long to try (64*T1, Timer F, unless stopping) */
static int exchange_ex(struct ims_line *l, int fd, int dport, const char *buf, const char *branch,
	int even_stopping, int limit_ms)
{
	struct sockaddr_storage ss = { 0 };
	socklen_t sl;
	int wait = l->t1, total = 0;
	struct timespec ts;

	if (l->af == AF_INET6) {
		struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&ss;

		s6->sin6_family = AF_INET6;
		s6->sin6_port = htons(dport);
		inet_pton(AF_INET6, l->pcscf, &s6->sin6_addr);
		sl = sizeof(*s6);
	} else {
		struct sockaddr_in *s4 = (struct sockaddr_in *)&ss;

		s4->sin_family = AF_INET;
		s4->sin_port = htons(dport);
		inet_pton(AF_INET, l->pcscf, &s4->sin_addr);
		sl = sizeof(*s4);
	}

	ast_mutex_lock(&l->lock);
	ast_copy_string(l->wait_branch, branch, sizeof(l->wait_branch));
	l->got = 0;
	memset(&l->resp, 0, sizeof(l->resp));
	ast_mutex_unlock(&l->lock);

	while (total < limit_ms && (even_stopping || !l->stop)) {
		if (sendto(fd, buf, strlen(buf), 0, (struct sockaddr *)&ss, sl) < 0)
			LOG(LOG_WARNING, l, "sendto: %s", strerror(errno));
		ast_mutex_lock(&l->lock);
		clock_gettime(CLOCK_REALTIME, &ts);
		ts.tv_sec += wait / 1000;
		ts.tv_nsec += (wait % 1000) * 1000000L;
		if (ts.tv_nsec >= 1000000000L) {
			ts.tv_sec++;
			ts.tv_nsec -= 1000000000L;
		}
		while (!l->got && (even_stopping || !l->stop))
			if (ast_cond_timedwait(&l->cond, &l->lock, &ts) == ETIMEDOUT)
				break;
		if (l->got) {
			l->wait_branch[0] = '\0';
			ast_mutex_unlock(&l->lock);
			return 0;
		}
		ast_mutex_unlock(&l->lock);
		total += wait;
		wait = wait * 2 > l->t2 ? l->t2 : wait * 2;
	}
	ast_mutex_lock(&l->lock);
	l->wait_branch[0] = '\0';
	ast_mutex_unlock(&l->lock);
	return -1;
}

/* our Contact: U:port_us, +sip.instance, the MMTel ICSI; expires < 0: none */
static int exchange(struct ims_line *l, int fd, int dport, const char *buf, const char *branch)
{
	return exchange_ex(l, fd, dport, buf, branch, 0, 64 * l->t1);
}

static void contact_hdr(struct ims_line *l, char *out, size_t len, int expires)
{
	char hp[96], ex[24] = "", inst[128] = "";

	hostport(l->inner, l->port_us, hp, sizeof(hp));
	if (expires >= 0)
		snprintf(ex, sizeof(ex), ";expires=%d", expires);
	if (*l->instance)
		snprintf(inst, sizeof(inst), ";+sip.instance=\"<%s>\"", l->instance);
	snprintf(out, len, "<sip:%s@%s>%s%s;+g.3gpp.icsi-ref=\"%s\"", l->imsi, hp, ex, inst, MMTEL);
}

/* Authorization for REGISTER: empty before a challenge, else the digest
 * with password (RES, or empty with auts) */
static void authorization(struct ims_line *l, char *out, size_t len,
	const unsigned char *pw, size_t pwlen, const char *auts)
{
	char ha1[33], ha2[33], r[33], cn[17], nc[9];
	const unsigned char *p[2];
	size_t pl[2];
	char a1[512];
	int o;

	if (!*l->chal_nonce) {
		snprintf(out, len, "Digest username=\"%s\", realm=\"%s\", uri=\"sip:%s\", nonce=\"\", response=\"\"",
			l->impi, l->domain, l->domain);
		return;
	}
	snprintf(a1, sizeof(a1), "%s:%s:", l->impi, l->chal_realm);
	p[0] = (unsigned char *)a1;
	pl[0] = strlen(a1);
	p[1] = pw;
	pl[1] = pwlen;
	md5_hex(p, pl, pw && pwlen ? 2 : 1, ha1);
	md5_str(ha2, "REGISTER:sip:%s", l->domain);
	o = snprintf(out, len, "Digest username=\"%s\", realm=\"%s\", uri=\"sip:%s\", nonce=\"%s\", algorithm=AKAv1-MD5",
		l->impi, l->chal_realm, l->domain, l->chal_nonce);
	if (*l->chal_opaque)
		o += snprintf(out + o, len - o, ", opaque=\"%s\"", l->chal_opaque);
	if (auts)
		o += snprintf(out + o, len - o, ", auts=\"%s\"", auts);
	if (strstr(l->chal_qop, "auth")) {
		snprintf(nc, sizeof(nc), "%08x", ++l->nc);
		rnd_hex(cn, 8);
		md5_str(r, "%s:%s:%s:%s:auth:%s", ha1, l->chal_nonce, nc, cn, ha2);
		snprintf(out + o, len - o, ", response=\"%s\", qop=auth, nc=%s, cnonce=\"%s\"", r, nc, cn);
	} else {
		md5_str(r, "%s:%s:%s", ha1, l->chal_nonce, ha2);
		snprintf(out + o, len - o, ", response=\"%s\"", r);
	}
}

/* REGISTER: Security-Client for slot n, protected = with Security-Verify of
 * slot v (-1: none) */
static void build_register(struct ims_line *l, char *buf, size_t len, int n, int v,
	int expires, const char *auth, char *branch)
{
	char via[96], ct[512], sc[2048];
	size_t o = 0, a, e;

	rnd_hex(branch, 8);
	memmove(branch + 7, branch, 17);
	memcpy(branch, "z9hG4bK", 7);
	hostport(l->inner, l->port_us, via, sizeof(via));
	contact_hdr(l, ct, sizeof(ct), expires);
	sc[0] = '\0';
	for (a = 0; a < (size_t)l->nalgs; a++)
		for (e = 0; e < (size_t)l->nealgs && o < sizeof(sc); e++)
			o += snprintf(sc + o, sizeof(sc) - o,
				"%sipsec-3gpp;alg=%s;ealg=%s;mod=trans;prot=esp;spi-c=%u;spi-s=%u;port-c=%d;port-s=%d",
				o ? ", " : "", ALGS[l->algs[a]], EALGS[l->ealgs[e]], l->sa[n].spi_uc, l->sa[n].spi_us,
				l->sa[n].port_uc, l->port_us);
	l->cseq++;
	snprintf(buf, len,
		"REGISTER sip:%s SIP/2.0\r\n"
		"Via: SIP/2.0/UDP %s;branch=%s;rport\r\n"
		"Max-Forwards: 70\r\n"
		"From: <%s>;tag=%s\r\n"
		"To: <%s>\r\n"
		"Call-ID: %s\r\n"
		"CSeq: %u REGISTER\r\n"
		"Contact: %s\r\n"
		"Expires: %d\r\n"
		"Authorization: %s\r\n"
		"Require: sec-agree\r\n"
		"Proxy-Require: sec-agree\r\n"
		"Supported: path, sec-agree\r\n"
		"Allow: " ALLOW "\r\n"
		"Security-Client: %s\r\n"
		"%s%s%s"
		"P-Access-Network-Info: %s\r\n"
		"User-Agent: %s\r\n"
		"Content-Length: 0\r\n\r\n",
		l->domain, via, branch, l->impu_tmp, l->from_tag, l->impu_tmp, l->call_id, l->cseq,
		ct, expires, auth, sc,
		v >= 0 ? "Security-Verify: " : "", v >= 0 ? l->sa[v].server : "", v >= 0 ? "\r\n" : "",
		l->pani, l->user_agent);
}

/* ---- pjsip work on a SIP servant thread ----------------------------------- */

struct tp_req {
	struct ims_line *l;
	int fd;
	int port;
	pjsip_transport *tp;
};

static int tp_create_task(void *data)
{
	struct tp_req *r = data;
	pjsip_host_port a = { .host = pj_str(r->l->inner), .port = r->port };
	pj_status_t st;

	st = pjsip_udp_transport_attach2(ast_sip_get_pjsip_endpoint(),
		r->l->af == AF_INET6 ? PJSIP_TRANSPORT_UDP6 : PJSIP_TRANSPORT_UDP,
		r->fd, &a, 1, &r->tp);
	if (st != PJ_SUCCESS) {
		r->tp = NULL;
		return -1;
	}
	return 0;
}

static pjsip_transport *udp_transport(struct ims_line *l, int port, int *fd_out)
{
	struct tp_req r = { .l = l, .port = port };

	int own = netd_socket(l, "udp", port);

	if (own < 0)
		return NULL;
	/* pjsip gets a copy: whether it closes the socket when attaching fails
	 * depends on where it fails, so ours is closed in any case and the copy
	 * is never closed by us (at worst leaked when pjsip runs out of memory) */
	r.fd = fcntl(own, F_DUPFD_CLOEXEC, 0);
	close(own);
	if (r.fd < 0)
		return NULL;
	if (ast_sip_push_task_wait_servant(NULL, tp_create_task, &r) || !r.tp) {
		LOG(LOG_WARNING, l, "UDP transport on port %d: pjsip refused the socket", port);
		return NULL;
	}
	*fd_out = r.fd;
	return r.tp;
}

static int tp_destroy_task(void *data)
{
	pjsip_transport *tp = data;

	pjsip_transport_shutdown(tp);
	return 0;
}

static int tcp_destroy_task(void *data)
{
	pjsip_tpfactory *f = data;

	f->destroy(f);
	return 0;
}

/* pjsip's TCP transport takes its sockets from here (patch 9998): the
 * listener on port_us in the line's netns; no outgoing connections (our
 * requests go over UDP, and no other endpoint may reach into the netns) */
static pj_status_t tcp_sock_create(void *user_data, int af, const pj_sockaddr *rem, pj_sock_t *sock)
{
	struct ims_line *l = user_data;
	int fd;

	if (rem)
		return PJ_ENOTSUP;
	fd = netd_socket(l, "tcp", l->port_us);
	if (fd < 0)
		return PJ_EUNKNOWN;
	*sock = fd;
	return PJ_SUCCESS;
}

static int tcp_create_task(void *data)
{
	struct ims_line *l = data;
	pjsip_tcp_transport_cfg cfg;
	pj_str_t host = pj_str(l->inner);

	pjsip_tcp_transport_cfg_default(&cfg, l->af == AF_INET6 ? pj_AF_INET6() : pj_AF_INET());
	if (pj_sockaddr_init(cfg.af, &cfg.bind_addr, &host, l->port_us) != PJ_SUCCESS)
		return -1;
	cfg.addr_name.host = host;
	cfg.addr_name.port = l->port_us;
	cfg.sock_create = tcp_sock_create;
	cfg.sock_create_user_data = l;
	if (pjsip_tcp_transport_start3(ast_sip_get_pjsip_endpoint(), &cfg, &l->tcp) != PJ_SUCCESS) {
		l->tcp = NULL;
		return -1;
	}
	return 0;
}

static void slot_close(struct ims_line *l, int n)
{
	char req[96], ans[128];
	struct sa_slot *s = &l->sa[n];
	pjsip_transport *tp;

	if (s->reserved || s->applied) {
		snprintf(req, sizeof(req), "sa-clear %s %d", l->name, n);
		ctl_call(req, ans, sizeof(ans), NULL, 5);
	}
	/* the copy hook reads fd_uc under lines_lock: gone before pjsip closes it */
	ast_rwlock_wrlock(&lines_lock);
	ast_mutex_lock(&l->lock);
	tp = s->tp_uc;
	s->tp_uc = NULL;
	s->fd_uc = -1;
	s->reserved = s->applied = 0;
	s->server[0] = '\0';
	if (l->cur == n)
		l->cur = -1;
	ast_mutex_unlock(&l->lock);
	ast_rwlock_unlock(&lines_lock);
	if (tp)
		ast_sip_push_task_wait_servant(NULL, tp_destroy_task, tp);
}

/* everything of the line in pjsip and ims-netd down */
static void line_teardown(struct ims_line *l)
{
	pjsip_transport *us;
	pjsip_tpfactory *tcp;

	slot_close(l, 0);
	slot_close(l, 1);
	ast_rwlock_wrlock(&lines_lock);
	us = l->tp_us;
	tcp = l->tcp;
	l->tp_us = NULL;
	l->tcp = NULL;
	l->cur = -1;
	ast_rwlock_unlock(&lines_lock);
	if (us)
		ast_sip_push_task_wait_servant(NULL, tp_destroy_task, us);
	if (tcp)
		ast_sip_push_task_wait_servant(NULL, tcp_destroy_task, tcp);
	l->fd_us = -1;
	ast_mutex_lock(&l->lock);
	l->impu[0] = l->number[0] = l->service_route[0] = '\0';
	l->expires = 0;
	l->sub_call_id[0] = '\0';
	l->sub_until = 0;
	ast_mutex_unlock(&l->lock);
}

/* ---- the line thread ------------------------------------------------------ */

static int line_sleep(struct ims_line *l, int seconds)
{
	struct timespec ts;

	ast_mutex_lock(&l->lock);
	clock_gettime(CLOCK_REALTIME, &ts);
	ts.tv_sec += seconds;
	while (!l->stop && !l->rereg && !l->wake)
		if (ast_cond_timedwait(&l->cond, &l->lock, &ts) == ETIMEDOUT)
			break;
	l->wake = 0;
	ast_mutex_unlock(&l->lock);
	return l->stop;
}

/* the tunnel's inner address and P-CSCF from ims-netd's status; 0 = up */
static int tunnel_info(struct ims_line *l, char *inner, size_t ilen, char *pcscf, size_t plen, int *af)
{
	char ans[CTL_MSG_MAX], *row, *save = NULL, v6[64], v4[64], pc[512], tun[32];
	int r;

	r = ctl_call("status", ans, sizeof(ans), NULL, 5);
	if (r < 0)
		return -2;              /* ims-netd did not answer: no verdict */
	if (r)
		return -1;
	for (row = strtok_r(ans, "\n", &save); row; row = strtok_r(NULL, "\n", &save)) {
		size_t nl = strlen(l->name);
		char *p, *s2 = NULL;

		if (strncmp(row, l->name, nl) || row[nl] != ' ')
			continue;
		if (kv(row, "tunnel", tun, sizeof(tun)) || strcmp(tun, "up"))
			return -1;
		kv(row, "vip6", v6, sizeof(v6));
		kv(row, "vip4", v4, sizeof(v4));
		kv(row, "pcscf", pc, sizeof(pc));
		*af = (*v6 && strcmp(v6, "-")) ? AF_INET6 : AF_INET;
		ast_copy_string(inner, *af == AF_INET6 ? v6 : v4, ilen);
		if (!*inner || !strcmp(inner, "-"))
			return -1;
		/* the P-CSCFs of the inner address's family; the one in use is
		 * pcscf_ix of them, round robin (failover in line_thread) */
		{
			char fam[8][64];
			int nf = 0;

			for (p = strtok_r(pc, ",", &s2); p && nf < 8; p = strtok_r(NULL, ",", &s2))
				if ((strchr(p, ':') != NULL) == (*af == AF_INET6))
					ast_copy_string(fam[nf++], p, sizeof(fam[0]));
			l->n_pcscf = nf;
			if (!nf)
				return -1;
			ast_copy_string(pcscf, fam[l->pcscf_ix % nf], plen);
		}
		return 0;
	}
	return -1;
}

/* a list of names out of `list`, as indices; 0 when one is unknown */
static int alg_list(const char *v, const char *const *list, int nlist, int *ix, int max)
{
	char *copy = ast_strdupa(v), *t, *save = NULL;
	int n = 0;

	for (t = strtok_r(copy, ", ", &save); t; t = strtok_r(NULL, ", ", &save)) {
		int i;

		for (i = 0; i < nlist && strcasecmp(t, list[i]); i++)
			;
		if (i == nlist || n >= max)
			return 0;
		ix[n++] = i;
	}
	return n;
}

static int set_opt(struct ims_line *l, int o, const char *v, const char *origin)
{
	char tmp[160];
	int n, ix[4];

	switch (o) {
	case O_EXPIRES:
	case O_T1:
	case O_T2:
		n = atoi(v);
		if ((o == O_EXPIRES && n < 60) || (o != O_EXPIRES && (n < 50 || n > 60000)))
			return -1;
		break;
	case O_ALGS:
		if (!alg_list(v, ALGS, ARRAY_LEN(ALGS), ix, 4))
			return -1;
		break;
	case O_EALGS:
		if (!alg_list(v, EALGS, ARRAY_LEN(EALGS), ix, 4))
			return -1;
		break;
	}
	ast_copy_string(tmp, v, sizeof(tmp));
	ast_copy_string(l->opt[o], tmp, sizeof(l->opt[o]));
	ast_copy_string(l->origin[o], origin, sizeof(l->origin[o]));
	return 0;
}

static int prefix_of(const char *pfx, const char *s)
{
	return *pfx && *s && !strncmp(s, pfx, strlen(pfx));
}

/* the layers for this card (imsi/iccid empty before the identity is known)
 * into opt/origin and the fields the line works with; under l->lock */
static void resolve_opts(struct ims_line *l, const char *imsi, const char *iccid)
{
	struct ast_variable *v;
	int o, i;

	for (o = 0; o < O_COUNT; o++)
		set_opt(l, o, OPTS[o].def, "default");
	for (i = -1; i < nsims; i++) {
		char origin[80];

		if (i < 0) {
			v = l->vars;
			snprintf(origin, sizeof(origin), "[%s]", l->name);
		} else {
			if (!prefix_of(sims[i].imsi, imsi) && !prefix_of(sims[i].iccid, iccid))
				continue;
			v = sims[i].vars;
			snprintf(origin, sizeof(origin), "[%s] (SIM %s %s)", sims[i].name,
				*sims[i].imsi ? "imsi" : "iccid", *sims[i].imsi ? sims[i].imsi : sims[i].iccid);
		}
		for (; v; v = v->next)
			for (o = 0; o < O_COUNT; o++)
				if (!strcasecmp(v->name, OPTS[o].name) && set_opt(l, o, v->value, origin))
					ast_log(LOG_WARNING, "%s %s: bad %s = %s, kept %s\n", CONFIG_FILE, origin,
						v->name, v->value, l->opt[o]);
	}
	if (!*l->opt[O_CC] && *imsi) {
		cc_from_mcc(imsi, l->opt[O_CC], sizeof(l->opt[O_CC]));
		ast_copy_string(l->origin[O_CC], "from the IMSI's MCC", sizeof(l->origin[O_CC]));
	}
	ast_copy_string(l->pani, l->opt[O_PANI], sizeof(l->pani));
	ast_copy_string(l->user_agent, l->opt[O_UA], sizeof(l->user_agent));
	ast_copy_string(l->cc, l->opt[O_CC], sizeof(l->cc));
	l->req_expires = atoi(l->opt[O_EXPIRES]);
	l->t1 = atoi(l->opt[O_T1]);
	l->t2 = atoi(l->opt[O_T2]);
	if (l->t2 < l->t1)
		l->t2 = l->t1;
	l->nalgs = alg_list(l->opt[O_ALGS], ALGS, ARRAY_LEN(ALGS), l->algs, 4);
	l->nealgs = alg_list(l->opt[O_EALGS], EALGS, ARRAY_LEN(EALGS), l->ealgs, 4);
	l->reg_event = ast_true(l->opt[O_REGEVENT]);
	l->precond = ast_true(l->opt[O_PRECOND]);
}

static int load_identity(struct ims_line *l)
{
	char req[64], ans[512], imsi[20], md[8], imei[24], iccid[24] = "";
	char mcc[4], mnc[4];
	int r, mnc_digits;

	snprintf(req, sizeof(req), "identity %s", l->name);
	r = ctl_call(req, ans, sizeof(ans), NULL, 30);
	if (r) {
		set_detail(l, LS_DOWN, "identity: %s", r < 0 ? "ims-netd unreachable" : ans);
		return -1;
	}
	if (kv(ans, "imsi", imsi, sizeof(imsi)) || kv(ans, "mnc_digits", md, sizeof(md))
	    || strlen(imsi) < 6) {
		set_detail(l, LS_DOWN, "identity: no IMSI");
		return -1;
	}
	kv(ans, "imei", imei, sizeof(imei));
	kv(ans, "iccid", iccid, sizeof(iccid));
	mnc_digits = atoi(md) == 3 ? 3 : 2;
	snprintf(mcc, sizeof(mcc), "%.3s", imsi);
	snprintf(mnc, sizeof(mnc), "%s%.*s", mnc_digits == 2 ? "0" : "", mnc_digits, imsi + 3);
	ast_mutex_lock(&l->lock);
	ast_copy_string(l->imsi, imsi, sizeof(l->imsi));
	snprintf(l->domain, sizeof(l->domain), "ims.mnc%s.mcc%s.3gppnetwork.org", mnc, mcc);
	snprintf(l->impi, sizeof(l->impi), "%s@%s", imsi, l->domain);
	snprintf(l->impu_tmp, sizeof(l->impu_tmp), "sip:%s@%s", imsi, l->domain);
	l->instance[0] = '\0';
	if (strlen(imei) >= 14 && strspn(imei, "0123456789") == strlen(imei))
		snprintf(l->instance, sizeof(l->instance), "urn:gsma:imei:%.8s-%.6s-0", imei, imei + 8);
	ast_copy_string(l->iccid, iccid, sizeof(l->iccid));
	resolve_opts(l, imsi, iccid);
	ast_mutex_unlock(&l->lock);
	return 0;
}

static int base64_nonce(const char *nonce, char *rand_hex, char *autn_hex)
{
	unsigned char b[64];
	int n = ast_base64decode(b, nonce, sizeof(b)), i;

	if (n < 32)
		return -1;
	for (i = 0; i < 16; i++) {
		sprintf(rand_hex + 2 * i, "%02x", b[i]);
		sprintf(autn_hex + 2 * i, "%02x", b[16 + i]);
	}
	return 0;
}

static int hexbin(const char *h, unsigned char *out, size_t max)
{
	size_t n = 0;

	while (h[0] && h[1] && n < max && isxdigit((unsigned char)h[0])) {
		unsigned int x;

		if (sscanf(h, "%2x", &x) != 1)
			break;
		out[n++] = x;
		h += 2;
	}
	return n;
}

/* the challenge of l->resp into the line */
static void take_challenge(struct ims_line *l)
{
	ast_copy_string(l->chal_nonce, l->resp.nonce, sizeof(l->chal_nonce));
	ast_copy_string(l->chal_realm, *l->resp.realm ? l->resp.realm : l->domain, sizeof(l->chal_realm));
	ast_copy_string(l->chal_opaque, l->resp.opaque, sizeof(l->chal_opaque));
	ast_copy_string(l->chal_qop, l->resp.qop, sizeof(l->chal_qop));
	l->nc = 0;
}

static void take_registration(struct ims_line *l)
{
	char *copy, *u, *save = NULL;
	char impu[160] = "", number[40] = "";

	copy = ast_strdupa(l->resp.pau);
	for (u = strtok_r(copy, ",", &save); u; u = strtok_r(NULL, ",", &save)) {
		char *s = strchr(u, '<'), *e;

		if (!s || !(e = strchr(s, '>')))
			continue;
		*e = '\0';
		s++;
		if (!strncasecmp(s, "sip:", 4) && !*impu)
			ast_copy_string(impu, s, sizeof(impu));
		if (!*number) {
			const char *n = !strncasecmp(s, "tel:", 4) ? s + 4 : (!strncasecmp(s, "sip:+", 5) ? s + 4 : NULL);

			if (n && *n == '+')
				snprintf(number, sizeof(number), "%.*s", (int)strspn(n, "+0123456789"), n);
		}
	}
	ast_mutex_lock(&l->lock);
	ast_copy_string(l->impu, *impu ? impu : l->impu_tmp, sizeof(l->impu));
	ast_copy_string(l->number, number, sizeof(l->number));
	ast_copy_string(l->service_route, l->resp.sroute, sizeof(l->service_route));
	l->expires = l->resp.expires > 0 ? l->resp.expires : 3600;
	l->registered_at = time(NULL);
	ast_mutex_unlock(&l->lock);
}

/* reserve slot n: its client socket, transport and inbound SPIs */
static int slot_open(struct ims_line *l, int n)
{
	char req[192], ans[256], v[32];
	pjsip_transport *tp;
	int fd = -1;

	slot_close(l, n);
	tp = udp_transport(l, l->port_uc[n], &fd);
	if (!tp)
		return -1;
	ast_rwlock_wrlock(&lines_lock);
	l->sa[n].tp_uc = tp;
	l->sa[n].fd_uc = fd;
	l->sa[n].port_uc = l->port_uc[n];
	l->sa[n].sessions = 0;
	l->sa[n].gen++;
	ast_rwlock_unlock(&lines_lock);
	snprintf(req, sizeof(req), "sa-reserve %s %d %s %d %d", l->name, n, l->pcscf,
		l->port_uc[n], l->port_us);
	if (ctl_call(req, ans, sizeof(ans), NULL, 5)) {
		LOG(LOG_WARNING, l, "sa-reserve: %s", ans);
		slot_close(l, n);
		return -1;
	}
	kv(ans, "spi_uc", v, sizeof(v));
	l->sa[n].spi_uc = strtoul(v, NULL, 10);
	kv(ans, "spi_us", v, sizeof(v));
	l->sa[n].spi_us = strtoul(v, NULL, 10);
	l->sa[n].reserved = 1;
	return 0;
}

/*
 * One registration into slot n (TS 24.229 5.1.1.2, 5.1.1.4; TS 33.203 7.4):
 *   initial (cur < 0): REGISTER unprotected U:uc(n) -> P:5060
 *   refresh: REGISTER protected over slot cur, Security-Client of slot n
 *   401: IMS-AKA (RES from ims-netd), sa-apply slot n, REGISTER protected
 *        U:uc(n) -> P:ps(n) -> 200
 *   200 to a refresh without a challenge: slot cur stays.
 * Returns 0 when registered.
 */
/* why a REGISTER failed: no answer and 5xx try another P-CSCF (TS 24.229
 * 5.1.1.2, wwand-ims sipd/line_ue.uc pcscf_failed); a 4xx is about us */
enum { REGF_OTHER, REGF_TIMEOUT, REGF_5XX };

static int reg_fail_of(const struct ims_line *l)
{
	return l->resp.code >= 500 && l->resp.code < 600 ? REGF_5XX : REGF_OTHER;
}

static int do_register(struct ims_line *l, int n)
{
	char buf[6144], auth[1024], branch[32], rand_hex[33], autn_hex[33];
	char req[256], ans[512];
	unsigned char res[16];
	int v = l->cur, fd, port, r, attempt, rlen;
	struct sec_entry se;

	l->reg_fail = REGF_OTHER;
	if (slot_open(l, n))
		return -1;

	if (v < 0) {
		l->chal_nonce[0] = '\0';
		rnd_hex(l->call_id, 12);
		strcat(l->call_id, "@asterisk-ims");
		rnd_hex(l->from_tag, 6);
		l->cseq = 0;
	}
	authorization(l, auth, sizeof(auth), l->res, l->res_len, NULL);
	build_register(l, buf, sizeof(buf), n, v, l->req_expires, auth, branch);
	fd = v < 0 ? l->sa[n].fd_uc : l->sa[v].fd_uc;
	port = v < 0 ? 5060 : l->sa[v].port_ps;
	if (exchange(l, fd, port, buf, branch)) {
		set_detail(l, LS_REGISTERING, "no answer to REGISTER");
		l->reg_fail = REGF_TIMEOUT;
		return -1;
	}
	if (v >= 0 && l->resp.code >= 200 && l->resp.code < 300) {
		/* refreshed without a challenge: the old SAs stay */
		take_registration(l);
		slot_close(l, n);
		return 0;
	}
	for (attempt = 0; attempt < 2; attempt++) {
		if (l->resp.code != 401 || !l->resp.chal) {
			set_detail(l, LS_REGISTERING, "REGISTER: %d %s", l->resp.code, l->resp.reason);
			l->reg_fail = reg_fail_of(l);
			return -1;
		}
		if (strcasecmp(l->resp.algorithm, "AKAv1-MD5")) {
			set_detail(l, LS_REGISTERING, "REGISTER: algorithm %s", l->resp.algorithm);
			return -1;
		}
		if (l->resp.server_cut) {
			set_detail(l, LS_REGISTERING, "Security-Server longer than %d characters", SEC_MAX - 1);
			return -1;
		}
		if (sec_choose(l, l->resp.server, &se)) {
			set_detail(l, LS_REGISTERING, "no acceptable Security-Server");
			return -1;
		}
		take_challenge(l);
		ast_copy_string(l->sa[n].server, l->resp.server, sizeof(l->sa[n].server));
		if (base64_nonce(l->chal_nonce, rand_hex, autn_hex)) {
			set_detail(l, LS_REGISTERING, "nonce is not RAND || AUTN");
			return -1;
		}
		snprintf(req, sizeof(req), "imsaka %s %s %s", l->name, rand_hex, autn_hex);
		r = ctl_call(req, ans, sizeof(ans), NULL, 30);
		if (r) {
			set_detail(l, LS_REGISTERING, "ims-aka: %s", r < 0 ? "ims-netd unreachable" : ans);
			return -1;
		}
		if (!strncmp(ans, "RES ", 4))
			break;
		if (strncmp(ans, "AUTS ", 5) || attempt) {
			set_detail(l, LS_REGISTERING, "ims-aka: %.60s", ans);
			return -1;
		}
		/* RFC 3310 3.4: AUTS in a new REGISTER, digest with an empty password */
		{
			unsigned char ab[32];
			char auts[64];
			int an = hexbin(ans + 5, ab, sizeof(ab));

			ast_base64encode(auts, ab, an, sizeof(auts));
			LOG(LOG_NOTICE, l, "AKA sequence out of sync: REGISTER with AUTS");
			authorization(l, auth, sizeof(auth), NULL, 0, auts);
			build_register(l, buf, sizeof(buf), n, v, l->req_expires, auth, branch);
			if (exchange(l, fd, port, buf, branch)) {
				set_detail(l, LS_REGISTERING, "no answer to REGISTER (AUTS)");
				l->reg_fail = REGF_TIMEOUT;
				return -1;
			}
		}
	}
	rlen = hexbin(ans + 4, res, sizeof(res));
	if (rlen <= 0) {
		set_detail(l, LS_REGISTERING, "ims-aka: no RES");
		return -1;
	}
	snprintf(req, sizeof(req), "sa-apply %s %d %s %s %u %u %d %d", l->name, n, se.alg, se.ealg,
		se.spi_c, se.spi_s, se.port_c, se.port_s);
	if (ctl_call(req, ans, sizeof(ans), NULL, 5)) {
		set_detail(l, LS_REGISTERING, "sa-apply: %s", ans);
		LOG(LOG_WARNING, l, "sa-apply refused (%s): Security-Server %s %s spi %u/%u ports %d/%d",
			ans, se.alg, se.ealg, se.spi_c, se.spi_s, se.port_c, se.port_s);
		return -1;
	}
	ast_mutex_lock(&l->lock);
	l->sa[n].applied = 1;
	l->sa[n].port_pc = se.port_c;
	l->sa[n].port_ps = se.port_s;
	memcpy(l->res, res, rlen);
	l->res_len = rlen;
	ast_mutex_unlock(&l->lock);

	authorization(l, auth, sizeof(auth), l->res, l->res_len, NULL);
	build_register(l, buf, sizeof(buf), n, n, l->req_expires, auth, branch);
	if (exchange(l, l->sa[n].fd_uc, l->sa[n].port_ps, buf, branch)) {
		set_detail(l, LS_REGISTERING, "no answer to the protected REGISTER");
		l->reg_fail = REGF_TIMEOUT;
		return -1;
	}
	if (l->resp.code < 200 || l->resp.code >= 300) {
		set_detail(l, LS_REGISTERING, "protected REGISTER: %d %s", l->resp.code, l->resp.reason);
		l->reg_fail = reg_fail_of(l);
		return -1;
	}
	take_registration(l);
	ast_rwlock_wrlock(&lines_lock);
	l->cur = n;
	ast_rwlock_unlock(&lines_lock);
	return 0;
}

/* de-REGISTER (Expires 0) inside the SAs */
static void do_deregister(struct ims_line *l)
{
	char buf[6144], auth[1024], branch[32];
	int v = l->cur;

	if (v < 0 || !l->sa[v].applied)
		return;
	authorization(l, auth, sizeof(auth), l->res, l->res_len, NULL);
	build_register(l, buf, sizeof(buf), v, v, 0, auth, branch);
	/* at most 8 s: Timer F would hold up a shutdown for 32 */
	if (exchange_ex(l, l->sa[v].fd_uc, l->sa[v].port_ps, buf, branch, 1, 8000))
		LOG(LOG_NOTICE, l, "no answer to the de-REGISTER");
	else
		LOG(LOG_NOTICE, l, "de-registered: %d", l->resp.code);
}

/* SUBSCRIBE to our registration state (RFC 3680, TS 24.229 5.1.1.3) */
static void do_subscribe(struct ims_line *l)
{
	char buf[6144], branch[32], via[96], ct[512], route[1536], pc[96];
	int v = l->cur;

	if (v < 0)
		return;
	rnd_hex(branch, 8);
	memmove(branch + 7, branch, 17);
	memcpy(branch, "z9hG4bK", 7);
	hostport(l->inner, l->port_us, via, sizeof(via));
	hostport(l->pcscf, l->sa[v].port_ps, pc, sizeof(pc));
	contact_hdr(l, ct, sizeof(ct), -1);
	snprintf(route, sizeof(route), "<sip:%s;lr>%s%s", pc, *l->service_route ? ", " : "", l->service_route);
	rnd_hex(l->sub_call_id, 12);
	strcat(l->sub_call_id, "@asterisk-ims");
	rnd_hex(l->sub_from_tag, 6);
	l->sub_cseq = 1;
	snprintf(buf, sizeof(buf),
		"SUBSCRIBE %s SIP/2.0\r\n"
		"Via: SIP/2.0/UDP %s;branch=%s;rport\r\n"
		"Max-Forwards: 70\r\n"
		"Route: %s\r\n"
		"From: <%s>;tag=%s\r\n"
		"To: <%s>\r\n"
		"Call-ID: %s\r\n"
		"CSeq: 1 SUBSCRIBE\r\n"
		"Contact: %s\r\n"
		"Event: reg\r\n"
		"Accept: application/reginfo+xml\r\n"
		"Expires: 600000\r\n"
		"Security-Verify: %s\r\n"
		"Require: sec-agree\r\n"
		"Proxy-Require: sec-agree\r\n"
		"P-Preferred-Identity: <%s>\r\n"
		"P-Access-Network-Info: %s\r\n"
		"User-Agent: %s\r\n"
		"Allow: " ALLOW "\r\n"
		"Content-Length: 0\r\n\r\n",
		l->impu, via, branch, route, l->impu, l->sub_from_tag, l->impu, l->sub_call_id,
		ct, l->sa[v].server, l->impu, l->pani, l->user_agent);
	if (exchange(l, l->sa[v].fd_uc, l->sa[v].port_ps, buf, branch))
		LOG(LOG_NOTICE, l, "reg event: no answer to SUBSCRIBE");
	else if (l->resp.code >= 300)
		LOG(LOG_NOTICE, l, "reg event: SUBSCRIBE %d %s", l->resp.code, l->resp.reason);
	else {
		int ex = l->resp.expires > 0 ? l->resp.expires : 600000;

		ast_mutex_lock(&l->lock);
		l->sub_until = time(NULL) + ex;
		l->sub_slot = v;
		ast_mutex_unlock(&l->lock);
		LOG(LOG_NOTICE, l, "reg event: subscribed (%d, %d s)", l->resp.code, ex);
		return;
	}
	/* none: tried again with the next round of the registered loop */
	ast_mutex_lock(&l->lock);
	l->sub_call_id[0] = '\0';
	l->sub_until = time(NULL) + 120;  /* again in a minute */
	l->sub_slot = v;
	ast_mutex_unlock(&l->lock);
}

static void *line_thread(void *data)
{
	struct ims_line *l = data;
	int backoff = 5, netd_silent = 0, pc_tries = 0;

	while (!l->stop) {
		char inner[64], pcscf[64];
		int af, refresh_in;

		set_detail(l, LS_TUNNEL, "waiting for ims-netd's tunnel");
		while (!l->stop && tunnel_info(l, inner, sizeof(inner), pcscf, sizeof(pcscf), &af))
			line_sleep(l, 3);
		if (l->stop)
			break;
		/* a new tunnel brings its own P-CSCF list: start at its first */
		if (strcmp(inner, l->inner) && l->pcscf_ix) {
			l->pcscf_ix = 0;
			pc_tries = 0;
			continue;
		}
		if (load_identity(l)) {
			line_sleep(l, backoff);
			continue;
		}
		ast_mutex_lock(&l->lock);
		ast_copy_string(l->inner, inner, sizeof(l->inner));
		ast_copy_string(l->pcscf, pcscf, sizeof(l->pcscf));
		l->af = af;
		l->rereg = 0;
		ast_mutex_unlock(&l->lock);

		set_detail(l, LS_REGISTERING, "opening sockets");
		{
			int fd = -1;
			pjsip_transport *us = udp_transport(l, l->port_us, &fd);

			ast_rwlock_wrlock(&lines_lock);
			l->tp_us = us;
			l->fd_us = fd;
			ast_rwlock_unlock(&lines_lock);
			if (!us || ast_sip_push_task_wait_servant(NULL, tcp_create_task, l) || !l->tcp) {
				set_detail(l, LS_DOWN, "sockets in the line's netns failed");
				line_teardown(l);
				line_sleep(l, backoff);
				continue;
			}
		}
		set_detail(l, LS_REGISTERING, "REGISTER");
		if (do_register(l, 0)) {
			int wait = backoff, retry_after = l->resp.retry_after;

			LOG(LOG_WARNING, l, "registration failed: %s", l->detail);
			line_teardown(l);
			/* no answer or a server error: the next P-CSCF of the list,
			 * at once until each was tried, then the backoff */
			if (l->reg_fail != REGF_OTHER && l->n_pcscf > 1) {
				l->pcscf_ix = (l->pcscf_ix + 1) % l->n_pcscf;
				if (++pc_tries < l->n_pcscf) {
					LOG(LOG_NOTICE, l, "trying P-CSCF %d of %d", l->pcscf_ix + 1, l->n_pcscf);
					line_sleep(l, 2);
					continue;
				}
				pc_tries = 0;
			}
			/* 500/503 with Retry-After: not before then (RFC 3261 21.5) */
			if (l->reg_fail == REGF_5XX && retry_after > wait)
				wait = retry_after;
			line_sleep(l, wait);
			backoff = backoff < 300 ? backoff * 2 : 300;
			continue;
		}
		backoff = 5;
		pc_tries = 0;
		{
			char m[200];

			ast_copy_string(m, l->impu, sizeof(m));
			set_detail(l, LS_REGISTERED, "%s, %d s", m, l->expires);
			LOG(LOG_NOTICE, l, "registered as %s for %d s (P-CSCF %s)", m, l->expires, l->pcscf);
		}
		if (l->reg_event)
			do_subscribe(l);

		/* registered: refresh before expiry, follow the tunnel */
		while (!l->stop) {
			char in2[64], pc2[64];
			int af2, elapsed, ti;

			refresh_in = l->expires > 1200 ? l->expires - 600 : l->expires / 2;
			elapsed = time(NULL) - l->registered_at;
			if (l->rereg) {
				ast_mutex_lock(&l->lock);
				l->rereg = 0;
				ast_mutex_unlock(&l->lock);
				break;
			}
			ti = tunnel_info(l, in2, sizeof(in2), pc2, sizeof(pc2), &af2);
			if (ti == -2) {
				/* ims-netd busy or restarting: the tunnel is not known to be down */
				if (++netd_silent < 4) {
					line_sleep(l, 5);
					continue;
				}
				LOG(LOG_NOTICE, l, "ims-netd does not answer: registering again");
				break;
			}
			netd_silent = 0;
			/* the reg event: renewed before it ends, after the network
			 * ended it, and in the slot of a new registration */
			if (l->reg_event && (time(NULL) >= l->sub_until - 60 || l->sub_slot != l->cur))
				do_subscribe(l);
			if (ti || strcmp(in2, l->inner) || strcmp(pc2, l->pcscf)) {
				LOG(LOG_NOTICE, l, "tunnel changed or down: registering again");
				break;
			}
			if (elapsed >= refresh_in) {
				int n = 1 - l->cur;

				/* the slot to reuse must not carry a call (TS 33.203 7.4) */
				if (l->sa[n].sessions && elapsed < l->expires - 60) {
					line_sleep(l, 10);
					continue;
				}
				if (do_register(l, n)) {
					LOG(LOG_WARNING, l, "refresh failed: %s", l->detail);
					/* the registration in slot cur still holds, and its calls */
					if (l->cur >= 0 && l->cur != n)
						slot_close(l, n);
					if (l->cur >= 0 && elapsed + 30 < l->expires - 30) {
						char why[sizeof(l->detail)];

						ast_copy_string(why, l->detail, sizeof(why));
						set_detail(l, LS_REGISTERED, "refresh failed, retrying: %s", why);
						/* Retry-After, as long as the registration lasts */
						line_sleep(l, l->reg_fail == REGF_5XX && l->resp.retry_after > 30
							&& elapsed + l->resp.retry_after + 30 < l->expires - 30
							? l->resp.retry_after : 30);
						continue;
					}
					break;
				}
				{
					char m[200];

					ast_copy_string(m, l->impu, sizeof(m));
					set_detail(l, LS_REGISTERED, "%s, %d s", m, l->expires);
					LOG(LOG_NOTICE, l, "registration refreshed (slot %d, %d s)", l->cur, l->expires);
				}
				continue;
			}
			line_sleep(l, 5);
		}
		if (l->stop)
			do_deregister(l);
		line_teardown(l);
		set_detail(l, LS_DOWN, "registering again");
		if (!l->stop)
			line_sleep(l, 2);
	}
	set_detail(l, LS_STOPPED, "stopped");
	return NULL;
}

/* ---- pjsip module: our raw exchanges, the line's headers, response copies -- */

/* host (as pjsip parsed it, IPv6 without brackets) is the address a:
 * compared as addresses, not as text (case, zero compression) */
static int same_addr(const pj_str_t *host, const char *a)
{
	char h[64];
	unsigned char x[16], y[16];
	int af;

	pjstr_copy(h, sizeof(h), host);
	af = strchr(a, ':') ? AF_INET6 : AF_INET;
	return inet_pton(af, h, x) == 1 && inet_pton(af, a, y) == 1
		&& !memcmp(x, y, af == AF_INET6 ? 16 : 4);
}

static void fill_resp(struct ims_line *l, pjsip_rx_data *rdata)
{
	pjsip_msg *msg = rdata->msg_info.msg;
	struct resp *r = &l->resp;
	pjsip_www_authenticate_hdr *wa;
	pjsip_contact_hdr *c = NULL;
	pjsip_expires_hdr *eh;

	r->code = msg->line.status.code;
	pjstr_copy(r->reason, sizeof(r->reason), &msg->line.status.reason);
	wa = pjsip_msg_find_hdr(msg, PJSIP_H_WWW_AUTHENTICATE, NULL);
	if (wa && !pj_stricmp2(&wa->scheme, "digest")) {
		r->chal = 1;
		pjstr_copy(r->nonce, sizeof(r->nonce), &wa->challenge.digest.nonce);
		pjstr_copy(r->realm, sizeof(r->realm), &wa->challenge.digest.realm);
		pjstr_copy(r->algorithm, sizeof(r->algorithm), &wa->challenge.digest.algorithm);
		pjstr_copy(r->qop, sizeof(r->qop), &wa->challenge.digest.qop);
		pjstr_copy(r->opaque, sizeof(r->opaque), &wa->challenge.digest.opaque);
	}
	r->server_cut = hdr_join(msg, "Security-Server", r->server, sizeof(r->server)) < 0;
	hdr_join(msg, "P-Associated-URI", r->pau, sizeof(r->pau));
	hdr_join(msg, "Service-Route", r->sroute, sizeof(r->sroute));
	r->expires = -1;
	while ((c = pjsip_msg_find_hdr(msg, PJSIP_H_CONTACT, c ? c->next : NULL))) {
		pjsip_sip_uri *u;

		if (!c->uri || (!PJSIP_URI_SCHEME_IS_SIP(c->uri) && !PJSIP_URI_SCHEME_IS_SIPS(c->uri)))
			continue;
		u = pjsip_uri_get_uri(c->uri);
		if (u->port == l->port_us && same_addr(&u->host, l->inner)) {
			r->expires = c->expires;
			break;
		}
	}
	if (r->expires < 0 && (eh = pjsip_msg_find_hdr(msg, PJSIP_H_EXPIRES, NULL)))
		r->expires = eh->ivalue;
	{
		pjsip_retry_after_hdr *ra = pjsip_msg_find_hdr(msg, PJSIP_H_RETRY_AFTER, NULL);

		r->retry_after = ra && ra->ivalue > 0 ? (ra->ivalue > 3600 ? 3600 : (int)ra->ivalue) : 0;
	}
}

static pj_bool_t ims_on_rx_response(pjsip_rx_data *rdata)
{
	int i;

	if (!rdata->msg_info.cid || !rdata->msg_info.via)
		return PJ_FALSE;
	ast_rwlock_rdlock(&lines_lock);
	for (i = 0; i < nlines; i++) {
		struct ims_line *l = lines[i];
		int ours;

		ast_mutex_lock(&l->lock);
		ours = (*l->call_id && !pj_strcmp2(&rdata->msg_info.cid->id, l->call_id))
			|| (*l->sub_call_id && !pj_strcmp2(&rdata->msg_info.cid->id, l->sub_call_id));
		if (ours) {
			if (*l->wait_branch && !pj_strcmp2(&rdata->msg_info.via->branch_param, l->wait_branch)
			    && rdata->msg_info.msg->line.status.code >= 200 && !l->got) {
				fill_resp(l, rdata);
				l->got = 1;
				ast_cond_broadcast(&l->cond);
			}
			ast_mutex_unlock(&l->lock);
			ast_rwlock_unlock(&lines_lock);
			return PJ_TRUE;        /* ours, retransmissions included */
		}
		ast_mutex_unlock(&l->lock);
	}
	ast_rwlock_unlock(&lines_lock);
	return PJ_FALSE;
}

/* the reg event's NOTIFY body: did the network end our registration? */
/* the value of attribute name in the start tag [tag, end) */
static int xml_attr(const char *tag, const char *end, const char *name, char *out, size_t len)
{
	size_t nl = strlen(name);
	const char *p;

	for (p = tag; p && p < end; p++) {
		p = memmem(p, end - p, name, nl);
		if (!p)
			break;
		if (p > tag && isspace((unsigned char)p[-1]) && p[nl] == '=' && (p[nl + 1] == '"' || p[nl + 1] == '\'')) {
			const char *v = p + nl + 2, *e = memchr(v, p[nl + 1], end - v);

			if (!e)
				return -1;
			snprintf(out, len, "%.*s", (int)(e - v), v);
			return 0;
		}
	}
	return -1;
}

/*
 * reginfo (RFC 3680): did the network end our registration? Either the
 * <registration> of our IMPU is terminated, or in it our own <contact>
 * (its <uri> carries our IMSI as user and port_us) is.
 */
/* what a reginfo document says about our binding (RFC 3680, TS 24.229
 * 5.1.1.3; wwand-ims ue/regevent.uc fate()): 0 nothing for us, 1 terminated
 * (the IMPU's registration or our contact), 2 shortened to *expires seconds
 * (re-authenticate before then). Another contact of the subscriber is not
 * ours to act on. */
#define REG_TERMINATED 1
#define REG_SHORTENED  2
static int reginfo_fate(const struct ims_line *l, const char *x, int *expires)
{
	const char *reg, *rend;
	char v[256], port[16];

	snprintf(port, sizeof(port), ":%d", l->port_us);
	for (reg = strstr(x, "<registration"); reg; reg = strstr(rend, "<registration")) {
		const char *tend = strchr(reg, '>'), *c, *cend;

		if (!tend)
			return 0;
		rend = strstr(tend, "</registration>");
		if (!rend)
			rend = tend + strlen(tend);
		if (xml_attr(reg, tend, "aor", v, sizeof(v)) || strcasecmp(v, l->impu))
			continue;
		if (!xml_attr(reg, tend, "state", v, sizeof(v)) && !strcmp(v, "terminated"))
			return REG_TERMINATED;
		for (c = memmem(tend, rend - tend, "<contact", 8); c && c < rend;
		     c = memmem(cend, rend - cend, "<contact", 8)) {
			const char *ctend = memchr(c, '>', rend - c), *u, *ue;

			if (!ctend)
				break;
			cend = memmem(ctend, rend - ctend, "</contact>", 10);
			if (!cend)
				cend = rend;
			u = memmem(ctend, cend - ctend, "<uri>", 5);
			ue = u ? memmem(u, cend - u, "</uri>", 6) : NULL;
			if (!u || !ue || !memmem(u, ue - u, l->imsi, strlen(l->imsi))
			    || !memmem(u, ue - u, port, strlen(port)))
				continue;
			if (!xml_attr(c, ctend, "state", v, sizeof(v)) && !strcmp(v, "terminated"))
				return REG_TERMINATED;
			if (!xml_attr(c, ctend, "event", v, sizeof(v)) && !strcmp(v, "shortened")) {
				char e[16];
				long n;

				if (xml_attr(c, ctend, "expires", e, sizeof(e)))
					continue;
				n = strtol(e, NULL, 10);
				*expires = n < 1 ? 1 : n > 86400 ? 86400 : (int)n;
				return REG_SHORTENED;
			}
		}
	}
	return 0;
}

static pjsip_module ims_module;
/* an initial INVITE whose Require: precondition we took (precondition_take) */
#define PRE_MARK "X-Asterisk-IMS-Precondition"

/* ---- preconditions (RFC 3312, TS 24.229 6.1.2; wwand-ims ue/call.uc) ------
 * An MT INVITE may require them. Over WLAN our segment has its resources at
 * once (no bearer to wait for): the answer goes in a reliable 183 with
 * curr local sendrecv, the network tells with an UPDATE when its segment is
 * up, and the 180 follows once both are. pjsip knows no "precondition": it
 * is taken out of Require here and the flow is done in the supplement. */

/* whether an SDP text reports its sender's segment as up */
static int qos_local_up(const char *sdp, size_t len)
{
	return sdp && memmem(sdp, len, "a=curr:qos local sendrecv", 25) != NULL;
}

/* an initial INVITE requiring precondition with an offer that has qos lines:
 * the option comes out of Require (else pjsip answers 420); 1 when taken */
static int precondition_take(pjsip_rx_data *rdata)
{
	pjsip_msg *msg = rdata->msg_info.msg;
	pjsip_require_hdr *rq = NULL, *next;
	pj_str_t pre = pj_str("precondition");
	int taken = 0;

	if (!msg->body || !msg->body->len
	    || !memmem(msg->body->data, msg->body->len, ":qos ", 5))
		return 0;
	for (rq = pjsip_msg_find_hdr(msg, PJSIP_H_REQUIRE, NULL); rq; rq = next) {
		unsigned k, j;

		next = pjsip_msg_find_hdr(msg, PJSIP_H_REQUIRE, rq->next);
		for (k = 0, j = 0; k < rq->count; k++) {
			if (!pj_stricmp(&rq->values[k], &pre)) {
				taken = 1;
				continue;
			}
			rq->values[j++] = rq->values[k];
		}
		rq->count = j;
		if (!rq->count) {
			if (rdata->msg_info.require == rq)
				rdata->msg_info.require = next;
			pj_list_erase(rq);
		}
	}
	return taken;
}

/* a Via parameter of our own, never on the wire: rport set by us */
#define RPORT_MARK "x-ims-rport"

/* requests of the network: OPTIONS and our reg event's NOTIFY are answered
 * here; the Request-URI of a new INVITE gets the line's number as user */
static pj_bool_t ims_on_rx_request(pjsip_rx_data *rdata)
{
	struct ims_line *l;
	int which, respond = 0, notify = 0;
	pjsip_method *m = &rdata->msg_info.msg->line.req.method;
	pj_str_t mn = pj_str((char *)RPORT_MARK);
	pjsip_param *mk;

	/* the mark is ours alone: one that came from outside goes, on any
	 * transport, or its response would lose the rport echo asked for */
	if (rdata->msg_info.via)
		while ((mk = pjsip_param_find(&rdata->msg_info.via->other_param, &mn)))
			pj_list_erase(mk);

	ast_rwlock_rdlock(&lines_lock);
	l = line_by_transport(rdata->tp_info.transport, &which);
	if (!l) {
		ast_rwlock_unlock(&lines_lock);
		return PJ_FALSE;
	}
	/* TS 33.203 7.1: the response goes back over the SA it came in on,
	 * port_us -> port_pc, the request's source. The P-CSCF's Via names
	 * port_ps and has no rport (Vodafone), and RFC 3261 18.2.2 would send
	 * to port_ps with no SA for it: the P-CSCF drops the plain text
	 * response and keeps retransmitting (paging OPTIONS). An rport set as
	 * the transport layer sets it makes pjsip answer to the source, for
	 * stateless responses and transactions alike. RFC 3581 echoes rport
	 * only when the client asked: the mark lets ims_on_tx_response take
	 * it off the response's Via again. */
	if (!PJSIP_TRANSPORT_IS_RELIABLE(rdata->tp_info.transport) && rdata->msg_info.via
		&& rdata->msg_info.via->rport_param < 0) {
		pjsip_param *mk = PJ_POOL_ZALLOC_T(rdata->tp_info.pool, pjsip_param);

		if (mk) {
			mk->name = pj_str((char *)RPORT_MARK);
			pj_list_push_back(&rdata->msg_info.via->other_param, mk);
			rdata->msg_info.via->rport_param = rdata->pkt_info.src_port;
		}
	}
	if (m->id == PJSIP_OPTIONS_METHOD) {
		respond = 1;
	} else if (!pj_stricmp2(&m->name, "NOTIFY") && rdata->msg_info.cid) {
		ast_mutex_lock(&l->lock);
		notify = *l->sub_call_id && !pj_strcmp2(&rdata->msg_info.cid->id, l->sub_call_id);
		ast_mutex_unlock(&l->lock);
		respond = notify;
	} else if (m->id == PJSIP_INVITE_METHOD && rdata->msg_info.to && !rdata->msg_info.to->tag.slen) {
		pjsip_uri *ru = rdata->msg_info.msg->line.req.uri;
		const char *user = !ast_strlen_zero(l->exten) ? l->exten : l->number;

		/* the mark is a header: the distributor clones the message for the
		 * session, endpt_info stays behind */
		if (l->precond && precondition_take(rdata)) {
			pj_str_t hn = pj_str((char *)PRE_MARK), hv = pj_str("1");
			pjsip_generic_string_hdr *h = pjsip_generic_string_hdr_create(rdata->tp_info.pool, &hn, &hv);

			if (h)
				pjsip_msg_add_hdr(rdata->msg_info.msg, (pjsip_hdr *)h);
		}

		if ((PJSIP_URI_SCHEME_IS_SIP(ru) || PJSIP_URI_SCHEME_IS_SIPS(ru)) && !ast_strlen_zero(user)) {
			pjsip_sip_uri *u = pjsip_uri_get_uri(ru);

			pj_strdup2(rdata->tp_info.pool, &u->user, user);
		}
	}
	if (notify) {
		pjsip_msg_body *b = rdata->msg_info.msg->body;
		pj_str_t ssn = pj_str("Subscription-State");
		pjsip_hdr *ss = pjsip_msg_find_hdr_by_name(rdata->msg_info.msg, &ssn, NULL);
		char ssv[128] = "";
		int fate = 0, short_exp = 0;

		if (ss)
			hdr_value(ss, ssv, sizeof(ssv));
		if (b && b->len > 0) {
			char *x = ast_malloc(b->len + 1);

			if (x) {
				memcpy(x, b->data, b->len);
				x[b->len] = '\0';
				ast_mutex_lock(&l->lock);
				if (*l->impu && *l->imsi)
					fate = reginfo_fate(l, x, &short_exp);
				ast_mutex_unlock(&l->lock);
				ast_free(x);
			}
		}
		ast_mutex_lock(&l->lock);
		if (fate == REG_TERMINATED) {
			ast_log(LOG_NOTICE, "[%s] reg event: the network ended the registration\n", l->name);
			l->rereg = 1;
			ast_cond_broadcast(&l->cond);
		} else if (fate == REG_SHORTENED && l->state == LS_REGISTERED) {
			/* the refresh at half of what is left, as wwand-ims does */
			ast_log(LOG_NOTICE, "[%s] reg event: registration shortened to %d s, "
				"refreshing in %d s\n", l->name, short_exp, short_exp > 1 ? short_exp / 2 : 1);
			l->registered_at = time(NULL);
			l->expires = short_exp;
			l->wake = 1;
			ast_cond_broadcast(&l->cond);
		}
		if (strstr(ssv, "terminated")) {
			l->sub_call_id[0] = '\0';
			l->sub_until = 0;   /* subscribe again */
		}
		ast_mutex_unlock(&l->lock);
	}
	ast_rwlock_unlock(&lines_lock);
	if (respond)
		pjsip_endpt_respond_stateless(ast_sip_get_pjsip_endpoint(), rdata, 200, NULL, NULL, NULL);
	return respond ? PJ_TRUE : PJ_FALSE;
}

static void add_hdr(pjsip_tx_data *tdata, const char *name, const char *value)
{
	pj_str_t n = pj_str((char *)name), v = pj_str((char *)value);

	if (pjsip_msg_find_hdr_by_name(tdata->msg, &n, NULL))
		return;
	pjsip_msg_add_hdr(tdata->msg, (pjsip_hdr *)pjsip_generic_string_hdr_create(tdata->pool, &n, &v));
}

static void add_hdr_always(pjsip_tx_data *tdata, const char *name, const char *value)
{
	pj_str_t n = pj_str((char *)name), v = pj_str((char *)value);

	pjsip_msg_add_hdr(tdata->msg, (pjsip_hdr *)pjsip_generic_string_hdr_create(tdata->pool, &n, &v));
}

/* a request leaving on a line's port_uc: Via names port_us, the sec-agree
 * and access headers (TS 24.229 5.1.2A, wwand-ims ue/call.uc common()) */
static pj_status_t ims_on_tx_request(pjsip_tx_data *tdata)
{
	struct ims_line *l;
	int which;
	pjsip_via_hdr *via;
	pj_str_t sec = pj_str("sec-agree");
	int has_req = 0;
	pjsip_require_hdr *rq = NULL;

	ast_rwlock_rdlock(&lines_lock);
	l = line_by_transport(tdata->tp_info.transport, &which);
	if (!l || which > 2) {
		ast_rwlock_unlock(&lines_lock);
		return PJ_SUCCESS;
	}
	/* pjsip may pick a line's transport for another endpoint that has none
	 * of its own of that type: nothing but the P-CSCF is reachable there */
	{
		char dst[PJ_INET6_ADDRSTRLEN + 1] = "";
		pj_str_t d;

		pj_sockaddr_print(&tdata->tp_info.dst_addr, dst, sizeof(dst), 0);
		d = pj_str(dst);
		if (same_addr(&d, l->pcscf))
			goto to_pcscf;
		ast_rwlock_unlock(&lines_lock);
		ast_log(LOG_WARNING, "[%s] a request to %s would leave through the line's transport: "
			"give that endpoint a transport of its own\n", l->name, dst);
		return PJ_EINVALIDOP;
	}
to_pcscf:
	if (which == 2) {
		/* port_us: the line's own requests leave from uc, not from here */
		ast_rwlock_unlock(&lines_lock);
		return PJ_SUCCESS;
	}
	via = pjsip_msg_find_hdr(tdata->msg, PJSIP_H_VIA, NULL);
	if (via)
		via->sent_by.port = l->port_us;
	add_hdr(tdata, "Security-Verify", l->sa[which].server);
	while ((rq = pjsip_msg_find_hdr(tdata->msg, PJSIP_H_REQUIRE, rq ? rq->next : NULL))) {
		unsigned k;

		for (k = 0; k < rq->count; k++)
			if (!pj_stricmp(&rq->values[k], &sec))
				has_req = 1;
	}
	if (!has_req)
		add_hdr_always(tdata, "Require", "sec-agree");
	add_hdr(tdata, "Proxy-Require", "sec-agree");
	add_hdr(tdata, "P-Access-Network-Info", l->pani);
	if (tdata->msg->line.req.method.id == PJSIP_INVITE_METHOD) {
		pjsip_to_hdr *to = PJSIP_MSG_TO_HDR(tdata->msg);

		if (to && !to->tag.slen && *l->impu) {
			char ppi[200];

			snprintf(ppi, sizeof(ppi), "<%s>", l->impu);
			add_hdr(tdata, "P-Preferred-Identity", ppi);
			add_hdr(tdata, "P-Preferred-Service", MMTEL_URN);
			add_hdr(tdata, "Accept-Contact", "*;+g.3gpp.icsi-ref=\"" MMTEL "\"");
		}
	}
	ast_rwlock_unlock(&lines_lock);
	return PJ_SUCCESS;
}

/* after printing: a response leaving on port_us (UDP or TCP) also goes
 * U:port_uc -> P:port_ps over UDP */
static pj_status_t ims_on_tx_response_copy(pjsip_tx_data *tdata)
{
	struct ims_line *l;
	int which, cur, fd;
	struct sockaddr_storage ss = { 0 };
	socklen_t sl;

	ast_rwlock_rdlock(&lines_lock);
	l = line_by_transport(tdata->tp_info.transport, &which);
	if (!l || which < 2 || (cur = l->cur) < 0 || !l->sa[cur].applied || !l->sa[cur].tp_uc
	    || l->sa[cur].fd_uc < 0) {
		ast_rwlock_unlock(&lines_lock);
		return PJ_SUCCESS;
	}
	fd = l->sa[cur].fd_uc;
	if (l->af == AF_INET6) {
		struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&ss;

		s6->sin6_family = AF_INET6;
		s6->sin6_port = htons(l->sa[cur].port_ps);
		inet_pton(AF_INET6, l->pcscf, &s6->sin6_addr);
		sl = sizeof(*s6);
	} else {
		struct sockaddr_in *s4 = (struct sockaddr_in *)&ss;

		s4->sin_family = AF_INET;
		s4->sin_port = htons(l->sa[cur].port_ps);
		inet_pton(AF_INET, l->pcscf, &s4->sin_addr);
		sl = sizeof(*s4);
	}
	if (tdata->buf.start && tdata->buf.cur > tdata->buf.start)
		sendto(fd, tdata->buf.start, tdata->buf.cur - tdata->buf.start, 0, (struct sockaddr *)&ss, sl);
	ast_rwlock_unlock(&lines_lock);
	return PJ_SUCCESS;
}

/* the rport ims_on_rx_request added comes off the response's Via before
 * it is printed (this module runs before the transport layer's printing) */
static pj_status_t ims_on_tx_response(pjsip_tx_data *tdata)
{
	pjsip_via_hdr *via = pjsip_msg_find_hdr(tdata->msg, PJSIP_H_VIA, NULL);
	pj_str_t mn = pj_str((char *)RPORT_MARK);
	pjsip_param *mk;

	if (via && (mk = pjsip_param_find(&via->other_param, &mn))) {
		pj_list_erase(mk);
		via->rport_param = -1;
	}
	return PJ_SUCCESS;
}

static pjsip_module ims_module = {
	.name = { "IMS line", 8 },
	.priority = PJSIP_MOD_PRIORITY_TRANSPORT_LAYER + 1,      /* before the distributor */
	.on_rx_request = ims_on_rx_request,
	.on_rx_response = ims_on_rx_response,
	.on_tx_request = ims_on_tx_request,
	.on_tx_response = ims_on_tx_response,
};

static pjsip_module ims_copy_module = {
	.name = { "IMS response copy", 17 },
	.priority = PJSIP_MOD_PRIORITY_TRANSPORT_LAYER - 1,      /* after printing */
	.on_tx_response = ims_on_tx_response_copy,
};

/* ---- endpoint identification ---------------------------------------------- */

static struct ast_sip_endpoint *ims_identify(pjsip_rx_data *rdata)
{
	struct ims_line *l;
	int which;
	char id[80];

	ast_rwlock_rdlock(&lines_lock);
	l = line_by_transport(rdata->tp_info.transport, &which);
	if (!l) {
		ast_rwlock_unlock(&lines_lock);
		return NULL;
	}
	ast_copy_string(id, l->endpoint, sizeof(id));
	ast_rwlock_unlock(&lines_lock);
	return ast_sorcery_retrieve_by_id(ast_sip_get_sorcery(), "endpoint", id);
}

static struct ast_sip_endpoint_identifier ims_identifier = {
	.identify_endpoint = ims_identify,
};

/* ---- the session side ------------------------------------------------------ */

/* pjsip's parsers keep pointers into the text: parse a copy in the pool */
static char *pool_dup(pj_pool_t *pool, const char *s, size_t *len)
{
	char *d;

	*len = strlen(s);
	d = pj_pool_alloc(pool, *len + 1);
	if (d)
		memcpy(d, s, *len + 1);
	return d;
}

static void *parse_hdr(pj_pool_t *pool, const char *name, const char *text)
{
	pj_str_t n = pj_str((char *)name);
	size_t len;
	char *t = pool_dup(pool, text, &len);

	return t ? pjsip_parse_hdr(pool, &n, t, len, NULL) : NULL;
}

static pjsip_uri *parse_uri(pj_pool_t *pool, const char *text)
{
	size_t len;
	char *t = pool_dup(pool, text, &len);

	return t ? pjsip_parse_uri(pool, t, len, 0) : NULL;
}

/* as a name-addr: what a From/To header's uri is (res_pjsip_session's
 * set_from_header() casts dlg->local.info->uri to pjsip_name_addr) */
static pjsip_uri *parse_nameaddr(pj_pool_t *pool, const char *text)
{
	size_t len;
	char *t = pool_dup(pool, text, &len);

	return t ? pjsip_parse_uri(pool, t, len, PJSIP_PARSE_URI_AS_NAMEADDR) : NULL;
}

static const char *DATASTORE_SLOT = "ims_line_slot";

static const struct ast_datastore_info slot_info = {
	.type = "ims_line_slot",
};

/* a call with preconditions: the state of the peer's segment, and where
 * our responses are */
struct pre_state {
	int remote;                   /* the peer's segment is up */
	int sent183;                  /* our answer went in the 183 */
	int rung;                     /* a 180 went out */
	int answer_held;              /* Asterisk answered: our 200 waits for the peer */
	int ring_queued;
};

static const struct ast_datastore_info pre_info = {
	.type = "ims_pre",
	.destroy = ast_free_ptr,
};

static struct pre_state *pre_get(struct ast_sip_session *session)
{
	struct ast_datastore *ds = ast_sip_session_get_datastore(session, "ims_pre");
	struct pre_state *p = ds ? ds->data : NULL;

	ao2_cleanup(ds);
	return p;
}

static void add_qos(pj_pool_t *pool, pjmedia_sdp_session *sdp, int remote)
{
	unsigned i;

	for (i = 0; i < sdp->media_count; i++) {
		pjmedia_sdp_media *m = sdp->media[i];
		const char *v[4];
		unsigned k, n = 0;

		if (!m->desc.port || pjmedia_sdp_media_find_attr2(m, "curr", NULL))
			continue;
		v[n++] = "qos local sendrecv";
		v[n++] = remote ? "qos remote sendrecv" : "qos remote none";
		for (k = 0; k < n && m->attr_count < PJMEDIA_MAX_SDP_ATTR; k++) {
			pj_str_t x = pj_str((char *)v[k]);

			m->attr[m->attr_count++] = pjmedia_sdp_attr_create(pool, "curr", &x);
		}
		{
			static const char *const des[] = { "qos mandatory local sendrecv", "qos mandatory remote sendrecv" };

			for (k = 0; k < 2 && m->attr_count < PJMEDIA_MAX_SDP_ATTR; k++) {
				pj_str_t x = pj_str((char *)des[k]);

				m->attr[m->attr_count++] = pjmedia_sdp_attr_create(pool, "des", &x);
			}
		}
		/* ask the peer to tell when its segment is up */
		if (!remote && m->attr_count < PJMEDIA_MAX_SDP_ATTR) {
			pj_str_t x = pj_str("qos remote sendrecv");

			m->attr[m->attr_count++] = pjmedia_sdp_attr_create(pool, "conf", &x);
		}
	}
}

static int pre_ring_task(void *data)
{
	struct ast_sip_session *session = data;
	pjsip_inv_session *inv = session->inv_session;
	struct pre_state *p = pre_get(session);
	pjsip_tx_data *tdata;

	if (p && (p->answer_held || !p->rung) && inv && inv->state == PJSIP_INV_STATE_EARLY
	    && pjsip_inv_answer(inv, p->answer_held ? 200 : 180, NULL, NULL, &tdata) == PJ_SUCCESS) {
		int held = p->answer_held;

		ast_sip_session_send_response(session, tdata);
		p->answer_held = 0;
		p->rung = p->rung || !held;
	}
	if (p)
		p->ring_queued = 0;
	ao2_ref(session, -1);
	return 0;
}

/* requests to a session: an initial INVITE with preconditions gets its
 * state; an UPDATE may bring the news that the peer's segment is up */
static int session_incoming(struct ast_sip_session *session, pjsip_rx_data *rdata)
{
	pjsip_msg *msg = rdata->msg_info.msg;
	pjsip_method *m = &msg->line.req.method;
	struct pre_state *p;

	pj_str_t mark = pj_str((char *)PRE_MARK);
	pjsip_hdr *mh = m->id == PJSIP_INVITE_METHOD ? pjsip_msg_find_hdr_by_name(msg, &mark, NULL) : NULL;

	if (mh)
		pj_list_erase(mh);
	if (mh && !pre_get(session)) {
		struct ast_datastore *ds = ast_sip_session_alloc_datastore(&pre_info, "ims_pre");

		if (ds && (ds->data = ast_calloc(1, sizeof(struct pre_state)))) {
			p = ds->data;
			p->remote = msg->body && qos_local_up(msg->body->data, msg->body->len);
			ast_sip_session_add_datastore(session, ds);
			ast_debug(1, "preconditions: in use, the peer's segment %s\n", p->remote ? "up" : "not yet up");
		}
		ao2_cleanup(ds);
		return 0;
	}
	if ((p = pre_get(session)) && msg->body && msg->body->len
	    && (m->id == PJSIP_OTHER_METHOD || m->id == PJSIP_INVITE_METHOD)
	    && qos_local_up(msg->body->data, msg->body->len)) {
		if (!p->remote)
			ast_debug(1, "preconditions: the peer's segment is up\n");
		p->remote = 1;
	}
	return 0;
}

/* our responses in a call with preconditions: the first answer in a 183
 * with Require: precondition; qos lines on each SDP; the 180 once both
 * segments are up */
static void pre_response(struct ast_sip_session *session, pjsip_tx_data *tdata)
{
	struct pre_state *p = pre_get(session);
	pjsip_cseq_hdr *cs = PJSIP_MSG_CSEQ_HDR(tdata->msg);
	int code = tdata->msg->line.status.code;
	pjsip_msg_body *b = tdata->msg->body;
	int sdp = b && !pj_stricmp2(&b->content_type.subtype, "sdp") && b->data;

	if (!p || !cs)
		return;
	/* Asterisk answered before the preconditions are met: a 183 (with the
	 * answer) now, the 200 once the peer's segment is up (pre_ring_task) */
	if (cs->method.id == PJSIP_INVITE_METHOD && code >= 200 && code < 300 && !p->remote) {
		tdata->msg->line.status.code = 183;
		tdata->msg->line.status.reason = pj_str("Session Progress");
		p->sent183 = 1;
		p->answer_held = 1;
		code = 183;
		if (sdp)
			add_hdr_always(tdata, "Require", "precondition");
	} else if (cs->method.id == PJSIP_INVITE_METHOD && code > 100 && code < 200) {
		if (sdp && !p->sent183 && !p->remote) {
			tdata->msg->line.status.code = 183;
			tdata->msg->line.status.reason = pj_str("Session Progress");
			p->sent183 = 1;
		} else if (code == 180 && !p->remote) {
			/* no alerting before the preconditions are met (RFC 3312 5.1):
			 * a 183 now, the 180 once the peer's segment is up */
			tdata->msg->line.status.code = 183;
			tdata->msg->line.status.reason = pj_str("Session Progress");
		} else if (code == 180) {
			p->rung = 1;
		}
		if (sdp)
			add_hdr_always(tdata, "Require", "precondition");
	}
	if (sdp)
		add_qos(tdata->pool, b->data, p->remote);
	/* the answer to the peer's UPDATE (or PRACK) that has it up: ring */
	if (code >= 200 && code < 300 && cs->method.id != PJSIP_INVITE_METHOD
	    && p->remote && p->sent183 && (p->answer_held || !p->rung) && !p->ring_queued
	    && session->inv_session && session->inv_session->state == PJSIP_INV_STATE_EARLY) {
		p->ring_queued = 1;
		if (ast_sip_push_task(session->serializer, pre_ring_task, ao2_bump(session))) {
			p->ring_queued = 0;
			ao2_ref(session, -1);
		}
	}
}

/* the caller's presentation, as res_pjsip_session's set_from_header reads
 * it: session->id of an outgoing session is the endpoint's own */
static int caller_restricted(struct ast_sip_session *session)
{
	struct ast_party_id id;
	int r;

	if (!session->channel)
		return 0;
	ast_party_id_init(&id);
	ast_channel_lock(session->channel);
	{
		struct ast_party_id eff = ast_channel_connected_effective_id(session->channel);

		ast_party_id_copy(&id, &eff);
	}
	ast_channel_unlock(session->channel);
	/* restricted only: a call without a caller ID (unavailable) keeps the
	 * line's identity, the network shows the line's number */
	r = (ast_party_id_presentation(&id) & AST_PRES_RESTRICTION) == AST_PRES_RESTRICTED;
	ast_party_id_free(&id);
	return r;
}

static void session_begin(struct ast_sip_session *session)
{
	struct ims_line *l;
	pjsip_dialog *dlg;
	pjsip_tpselector sel = { .type = PJSIP_TPSELECTOR_TRANSPORT };
	char ct[600];
	pjsip_contact_hdr *c;
	int cur;

	if (!session->inv_session || !(dlg = session->inv_session->dlg))
		return;
	ast_rwlock_rdlock(&lines_lock);
	l = line_by_endpoint(ast_sorcery_object_get_id(session->endpoint));
	if (!l || (cur = l->cur) < 0 || !l->sa[cur].tp_uc) {
		ast_rwlock_unlock(&lines_lock);
		return;
	}
	sel.u.transport = l->sa[cur].tp_uc;
	pjsip_dlg_set_transport(dlg, &sel);
	ast_atomic_fetchadd_int(&l->sa[cur].sessions, 1);
	{
		struct ast_datastore *ds = ast_sip_session_alloc_datastore(&slot_info, DATASTORE_SLOT);

		if (ds) {
			/* slot + 1 in the low two bits, the slot's generation above */
			ds->data = (void *)(uintptr_t)((((uintptr_t)l->sa[cur].gen & 0xffffff) << 2) | (cur + 1));
			ast_sip_session_add_datastore(session, ds);
			ao2_ref(ds, -1);
		}
	}

	/* our Contact: U:port_us, +sip.instance, the MMTel ICSI */
	contact_hdr(l, ct, sizeof(ct), -1);
	c = parse_hdr(dlg->pool, "Contact", ct);
	if (c)
		dlg->local.contact = c;

	if (dlg->role == PJSIP_ROLE_UAC) {
		pjsip_route_hdr route_set, *r;
		char routes[1536], pc[96], *rv, *save = NULL;

		/* From: our IMPU (the tag stays) */
		if (*l->impu) {
			pjsip_uri *u = parse_nameaddr(dlg->pool, l->impu);

			if (u)
				dlg->local.info->uri = u;
		}
		/* the preloaded Route: P-CSCF (protected port) + Service-Route */
		hostport(l->pcscf, l->sa[cur].port_ps, pc, sizeof(pc));
		snprintf(routes, sizeof(routes), "<sip:%s;lr>%s%s", pc, *l->service_route ? "," : "",
			l->service_route);
		pj_list_init(&route_set);
		for (rv = strtok_r(routes, ",", &save); rv; rv = strtok_r(NULL, ",", &save)) {
			rv = ast_strip(rv);
			r = parse_hdr(dlg->pool, "Route", rv);
			if (r)
				pj_list_push_back(&route_set, r);
		}
		if (!pj_list_empty(&route_set))
			pjsip_dlg_set_route_set(dlg, &route_set);

		/* the target: tel:+<E.164> for a number, else ;phone-context */
		if (PJSIP_URI_SCHEME_IS_SIP(dlg->target) || PJSIP_URI_SCHEME_IS_SIPS(dlg->target)) {
			pjsip_sip_uri *su = pjsip_uri_get_uri(dlg->target);
			char user[64], num[64], uri[256];
			pjsip_uri *nu;

			pjstr_copy(user, sizeof(user), &su->user);
			if (to_e164(l, user, num, sizeof(num)))
				snprintf(uri, sizeof(uri), "tel:%s;phone-context=%s", num, l->domain);
			else
				snprintf(uri, sizeof(uri), "tel:%s", num);
			nu = parse_uri(dlg->pool, uri);
			if (nu) {
				pjsip_uri *na = parse_nameaddr(dlg->pool, uri);

				dlg->target = nu;
				if (na)
					dlg->remote.info->uri = na;
			}
		}
	}
	ast_rwlock_unlock(&lines_lock);
}

static void session_destroy(struct ast_sip_session *session)
{
	struct ast_datastore *ds = ast_sip_session_get_datastore(session, DATASTORE_SLOT);
	struct ims_line *l;
	uintptr_t d;
	int slot;

	if (!ds)
		return;
	d = (uintptr_t)ds->data;
	slot = (int)(d & 3) - 1;
	ds->data = NULL;
	ast_sip_session_remove_datastore(session, DATASTORE_SLOT);
	ao2_ref(ds, -1);
	if (slot < 0)
		return;
	ast_rwlock_rdlock(&lines_lock);
	l = line_by_endpoint(ast_sorcery_object_get_id(session->endpoint));
	if (l && slot <= 1 && (l->sa[slot].gen & 0xffffff) == (d >> 2))
		ast_atomic_fetchadd_int(&l->sa[slot].sessions, -1);
	ast_rwlock_unlock(&lines_lock);
}

static int session_create_check(struct ast_sip_endpoint *endpoint, struct ast_sip_contact *contact,
	const char *location, const char *request_user, struct ast_stream_topology *req_topology)
{
	struct ims_line *l;
	int refuse = 0;

	ast_rwlock_rdlock(&lines_lock);
	l = line_by_endpoint(ast_sorcery_object_get_id(endpoint));
	if (l) {
		if (l->cur < 0) {
			ast_log(LOG_NOTICE, "[%s] not registered: call refused\n", l->name);
			refuse = 1;
		} else if (request_user && is_emergency_dialled(l, request_user)) {
			ast_log(LOG_WARNING, "[%s] emergency number %s: not supported over this line\n",
				l->name, request_user);
			refuse = 1;
		}
	}
	ast_rwlock_unlock(&lines_lock);
	return refuse;
}

/* swap the RTP/RTCP sockets of the session's streams for netns sockets */
static void swap_rtp(struct ims_line *l, struct ast_sip_session_media_state *ms)
{
	size_t i;
	int k;

	if (!ms)
		return;
	for (i = 0; i < AST_VECTOR_SIZE(&ms->sessions); i++) {
		struct ast_sip_session_media *sm = AST_VECTOR_GET(&ms->sessions, i);

		if (!sm || !sm->rtp)
			continue;
		for (k = 0; k < 2; k++) {
			int fd = ast_rtp_instance_fd(sm->rtp, k), nfd, fl;
			struct sockaddr_storage ss;
			socklen_t sl = sizeof(ss);
			int port;
			char addr[64];

			if (fd < 0 || getsockname(fd, (struct sockaddr *)&ss, &sl))
				continue;
			if (ss.ss_family == AF_INET6) {
				struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&ss;

				inet_ntop(AF_INET6, &s6->sin6_addr, addr, sizeof(addr));
				port = ntohs(s6->sin6_port);
			} else if (ss.ss_family == AF_INET) {
				struct sockaddr_in *s4 = (struct sockaddr_in *)&ss;

				inet_ntop(AF_INET, &s4->sin_addr, addr, sizeof(addr));
				port = ntohs(s4->sin_port);
			} else {
				continue;
			}
			if (!strcmp(addr, l->inner))
				continue;          /* swapped already */
			nfd = netd_socket(l, "udp", port);
			if (nfd < 0)
				continue;
			fl = fcntl(nfd, F_GETFL);
			fcntl(nfd, F_SETFL, fl | O_NONBLOCK);
			if (dup2(nfd, fd) < 0) {
				LOG(LOG_WARNING, l, "RTP socket swap: %s", strerror(errno));
			} else {
				fcntl(fd, F_SETFD, FD_CLOEXEC);
				if (!k) {
					struct ast_sockaddr la;

					if (ast_sockaddr_parse(&la, l->inner, PARSE_PORT_FORBID)) {
						ast_sockaddr_set_port(&la, port);
						ast_rtp_instance_set_local_address(sm->rtp, &la);
					}
				}
			}
			close(nfd);
		}
	}
}

/* the SDP's addresses: the inner address */
/* ---- b=AS, ptime (wwand-ims ue/call.uc audio_as) -------------------------
 * The P-CSCF sizes the voice bearer from b=AS (TS 29.213 6.3): it has to
 * cover the codec at the highest rate its fmtp allows, with the IP, UDP and
 * RTP headers of a 20 ms packet (40 bytes over IPv4, 60 over IPv6). */

/* the speech bits of a 20 ms frame per mode (TS 26.101, TS 26.201) */
static const int AMR_BITS[] = { 95, 103, 118, 134, 148, 159, 204, 244 };
static const int AMRWB_BITS[] = { 132, 177, 253, 285, 317, 365, 397, 461, 477 };

/* the highest mode of mode-set, else the top one; plus the payload header:
 * octet-aligned CMR and ToC bytes, bandwidth-efficient 4 + 6 bits (RFC 4867) */
static int amr_bytes(const int *tbl, int n, const char *fmtp)
{
	const char *ms = fmtp ? strcasestr(fmtp, "mode-set") : NULL;
	const char *oa = fmtp ? strcasestr(fmtp, "octet-align") : NULL;
	int top = -1, bits;

	if (ms && (ms = strchr(ms, '='))) {
		for (ms++; *ms && *ms != ';'; ms++)
			if (*ms >= '0' && *ms <= '9') {
				int m = (int)strtol(ms, (char **)&ms, 10);

				if (m >= 0 && m < n && m > top)
					top = m;
				ms--;
			}
	}
	bits = tbl[top >= 0 ? top : n - 1];
	if (oa && (oa = strchr(oa, '=')) && atoi(oa + 1) == 1)
		return 2 + (bits + 7) / 8;
	return (10 + bits + 7) / 8;
}

/* the RTP payload of one 20 ms packet, in bytes, for any codec: the
 * variable-rate ones (AMR, AMR-WB, EVS) at the top rate their fmtp allows;
 * the others as Asterisk's codec gives the length of 20 ms (the payload
 * mapping of the stream's RTP instance); what carries no speech 0; a codec
 * Asterisk cannot size counts as 64 kbit/s */
static int payload_bytes(const char *name, const char *fmtp, struct ast_rtp_codecs *codecs, int pt)
{
	if (!strcasecmp(name, "AMR"))
		return amr_bytes(AMR_BITS, ARRAY_LEN(AMR_BITS), fmtp);
	if (!strcasecmp(name, "AMR-WB"))
		return amr_bytes(AMRWB_BITS, ARRAY_LEN(AMRWB_BITS), fmtp);
	if (!strcasecmp(name, "EVS")) {
		/* the top of br, br-send, br-recv; none: up to 128 kbit/s. Plus a
		 * CMR and a ToC byte (header-full format) */
		double br = 0;
		const char *p = fmtp;

		while (p && (p = strcasestr(p, "br"))) {
			const char *e = strchr(p, '=');
			double v;

			if (!e)
				break;
			v = strtod(e + 1, (char **)&e);
			if (*e == '-')
				v = strtod(e + 1, NULL);
			if (v > br)
				br = v;
			p = e + 1;
		}
		return 2 + (int)(((br > 0 ? br : 128) * 20 + 7) / 8);
	}
	if (!strcasecmp(name, "telephone-event") || !strcasecmp(name, "CN"))
		return 0;
	if (codecs) {
		struct ast_rtp_payload_type *t = ast_rtp_codecs_get_payload(codecs, pt);
		int len = 0;

		if (t) {
			if (t->asterisk_format && t->format) {
				unsigned int rate = ast_format_get_sample_rate(t->format);

				if (rate)
					len = (int)ast_format_determine_length(t->format, rate / 50);
			}
			ao2_ref(t, -1);
		}
		if (len > 0)
			return len;
	}
	return 160;
}

static const char *static_pt_name(int pt)
{
	switch (pt) {
	case 0: return "PCMU";
	case 3: return "GSM";
	case 8: return "PCMA";
	case 9: return "G722";
	case 13: return "CN";
	case 18: return "G729";
	}
	return "";
}

/* b=AS in kbit/s for an audio section, -1 when it carries no speech */
static int audio_as(pjmedia_sdp_media *m, int ipv6, struct ast_rtp_codecs *codecs)
{
	int hdr = ipv6 ? 60 : 40, top = -1;
	unsigned f;

	for (f = 0; f < m->desc.fmt_count; f++) {
		char name[32] = "", fmtp[256] = "", pt[8];
		const pjmedia_sdp_attr *a;
		pjmedia_sdp_rtpmap rm;
		pjmedia_sdp_fmtp fp;
		int b;

		pjstr_copy(pt, sizeof(pt), &m->desc.fmt[f]);
		a = pjmedia_sdp_media_find_attr2(m, "rtpmap", &m->desc.fmt[f]);
		if (a && pjmedia_sdp_attr_get_rtpmap(a, &rm) == PJ_SUCCESS)
			pjstr_copy(name, sizeof(name), &rm.enc_name);
		else
			ast_copy_string(name, static_pt_name(atoi(pt)), sizeof(name));
		a = pjmedia_sdp_media_find_attr2(m, "fmtp", &m->desc.fmt[f]);
		if (a && pjmedia_sdp_attr_get_fmtp(a, &fp) == PJ_SUCCESS)
			pjstr_copy(fmtp, sizeof(fmtp), &fp.fmt_param);
		b = payload_bytes(name, fmtp, codecs, atoi(pt));
		if (b > 0) {
			/* bytes * 8 bits * 50 packets a second, kbit/s rounded up */
			int k = ((b + hdr) * 400 + 999) / 1000;

			if (k > top)
				top = k;
		}
	}
	return top;
}

static void add_attr(pj_pool_t *pool, pjmedia_sdp_media *m, const char *name, const char *value)
{
	pj_str_t v = pj_str((char *)value);

	if (!pjmedia_sdp_media_find_attr2(m, name, NULL) && m->attr_count < PJMEDIA_MAX_SDP_ATTR)
		m->attr[m->attr_count++] = pjmedia_sdp_attr_create(pool, name, &v);
}

/* audio: b=AS, ptime 20 and maxptime 240 where Asterisk left them out */
static void sdp_audio(pj_pool_t *pool, pjmedia_sdp_media *m, int ipv6, struct ast_rtp_codecs *codecs)
{
	int as;
	unsigned k;

	if (pj_stricmp2(&m->desc.media, "audio") || !m->desc.port)
		return;
	add_attr(pool, m, "ptime", "20");
	add_attr(pool, m, "maxptime", "240");
	for (k = 0; k < m->bandw_count; k++)
		if (!pj_stricmp2(&m->bandw[k]->modifier, "AS"))
			return;
	as = audio_as(m, ipv6, codecs);
	if (as > 0 && m->bandw_count < PJMEDIA_MAX_SDP_BANDW) {
		pjmedia_sdp_bandw *bw = PJ_POOL_ZALLOC_T(pool, pjmedia_sdp_bandw);

		bw->modifier = pj_str("AS");
		bw->value = as;
		m->bandw[m->bandw_count++] = bw;
	}
}

/* the RTP payload mapping of the stream behind SDP section i */
static struct ast_rtp_codecs *stream_codecs(struct ast_sip_session_media_state *st, unsigned i)
{
	struct ast_sip_session_media *sm;

	if (!st || i >= AST_VECTOR_SIZE(&st->sessions))
		return NULL;
	sm = AST_VECTOR_GET(&st->sessions, i);
	return sm && sm->rtp ? ast_rtp_instance_get_codecs(sm->rtp) : NULL;
}

static void sdp_rewrite(struct ims_line *l, pjsip_tx_data *tdata, struct ast_sip_session_media_state *st)
{
	pjsip_msg_body *b = tdata->msg->body;
	pjmedia_sdp_session *sdp;
	pj_str_t addr, type;
	unsigned i;

	if (!b || pj_stricmp2(&b->content_type.type, "application")
	    || pj_stricmp2(&b->content_type.subtype, "sdp") || !b->data)
		return;
	sdp = b->data;
	pj_strdup2(tdata->pool, &addr, l->inner);
	type = pj_str(l->af == AF_INET6 ? "IP6" : "IP4");
	sdp->origin.addr = addr;
	sdp->origin.addr_type = type;
	if (sdp->conn) {
		sdp->conn->addr = addr;
		sdp->conn->addr_type = type;
	}
	for (i = 0; i < sdp->media_count; i++) {
		if (sdp->media[i]->conn) {
			sdp->media[i]->conn->addr = addr;
			sdp->media[i]->conn->addr_type = type;
		}
		sdp_audio(tdata->pool, sdp->media[i], l->af == AF_INET6, stream_codecs(st, i));
	}
}

static void session_outgoing(struct ast_sip_session *session, pjsip_tx_data *tdata)
{
	struct ims_line *l;

	ast_rwlock_rdlock(&lines_lock);
	l = line_by_endpoint(ast_sorcery_object_get_id(session->endpoint));
	/* the initial INVITE: From is the IMPU. res_pjsip_session has set the
	 * dialog's From from the caller ID by now (set_from_header), after our
	 * session_begin; the S-CSCF accepts only a registered identity. CLIR (the
	 * caller's presentation restricted): From anonymous and Privacy: id, the
	 * IMPU stays in P-Preferred-Identity (TS 24.229 5.1.2A.1.5, TS 24.607;
	 * wwand-ims ue/call.uc) */
	if (l && *l->impu && tdata->msg->type == PJSIP_REQUEST_MSG
	    && tdata->msg->line.req.method.id == PJSIP_INVITE_METHOD && session->inv_session
	    && session->inv_session->dlg && session->inv_session->dlg->role == PJSIP_ROLE_UAC
	    && session->inv_session->state <= PJSIP_INV_STATE_CALLING) {
		pjsip_dialog *dlg = session->inv_session->dlg;
		pjsip_fromto_hdr *from = pjsip_msg_find_hdr(tdata->msg, PJSIP_H_FROM, NULL);
		int anon = caller_restricted(session);
		pjsip_uri *u = parse_nameaddr(dlg->pool, anon
			? "\"Anonymous\" <sip:anonymous@anonymous.invalid>" : l->impu);

		if (anon)
			add_hdr(tdata, "Privacy", "id");

		if (u) {
			dlg->local.info->uri = u;
			if (from)
				from->uri = pjsip_uri_clone(tdata->pool, u);
		}
	}
	if (l && tdata->msg->type == PJSIP_RESPONSE_MSG)
		pre_response(session, tdata);
	if (l && l->cur >= 0 && tdata->msg->body) {
		swap_rtp(l, session->pending_media_state);
		swap_rtp(l, session->active_media_state);
		sdp_rewrite(l, tdata, session->pending_media_state && AST_VECTOR_SIZE(&session->pending_media_state->sessions)
			? session->pending_media_state : session->active_media_state);
	}
	ast_rwlock_unlock(&lines_lock);
}

static struct ast_sip_session_supplement ims_supplement = {
	.priority = AST_SIP_SUPPLEMENT_PRIORITY_LAST,
	.session_begin = session_begin,
	.session_destroy = session_destroy,
	.outgoing_request = session_outgoing,
	.outgoing_response = session_outgoing,
	.incoming_request = session_incoming,
	.session_create = session_create_check,
};

/* ---- CLI and AMI ---------------------------------------------------------- */

static char *cli_show(struct ast_cli_entry *e, int cmd, struct ast_cli_args *a)
{
	int i;

	switch (cmd) {
	case CLI_INIT:
		e->command = "ims show lines";
		e->usage = "Usage: ims show lines\n       The IMS lines, their registration and tunnel.\n";
		return NULL;
	case CLI_GENERATE:
		return NULL;
	}
	ast_cli(a->fd, "%-8s %-18s %-20s %s\n", "Line", "Endpoint", "State", "Detail");
	ast_rwlock_rdlock(&lines_lock);
	for (i = 0; i < nlines; i++) {
		struct ims_line *l = lines[i];
		char num[64];

		ast_mutex_lock(&l->lock);
		ast_copy_string(num, l->number, sizeof(num));
		ast_cli(a->fd, "%-8s %-18s %-20s %s\n", l->name, l->endpoint, state_name(l->state), l->detail);
		if (l->state == LS_REGISTERED && l->cur >= 0)
			ast_cli(a->fd, "         inner %s, P-CSCF %s, slot %d (ports uc %d us %d -> pc %d ps %d), number %s\n",
				l->inner, l->pcscf, l->cur, l->sa[l->cur].port_uc, l->port_us,
				l->sa[l->cur].port_pc, l->sa[l->cur].port_ps, num);
		ast_mutex_unlock(&l->lock);
	}
	ast_rwlock_unlock(&lines_lock);
	return CLI_SUCCESS;
}

static char *complete_line(const char *word, int pos, int want)
{
	int i, wl = strlen(word);

	if (pos != want)
		return NULL;
	ast_rwlock_rdlock(&lines_lock);
	for (i = 0; i < nlines; i++)
		if (!strncasecmp(word, lines[i]->name, wl))
			ast_cli_completion_add(ast_strdup(lines[i]->name));
	ast_rwlock_unlock(&lines_lock);
	return NULL;
}

static char *cli_config(struct ast_cli_entry *e, int cmd, struct ast_cli_args *a)
{
	int i, o;

	switch (cmd) {
	case CLI_INIT:
		e->command = "ims show config";
		e->usage = "Usage: ims show config [<line>]\n"
			"       Each carrier option of the lines with the layer it comes from:\n"
			"       default, the line's section, or a SIM section (type = sim).\n";
		return NULL;
	case CLI_GENERATE:
		return complete_line(a->word, a->pos, 3);
	}
	if (a->argc > 4)
		return CLI_SHOWUSAGE;
	ast_rwlock_rdlock(&lines_lock);
	for (i = 0; i < nlines; i++) {
		struct ims_line *l = lines[i];

		if (a->argc == 4 && strcasecmp(a->argv[3], l->name))
			continue;
		ast_mutex_lock(&l->lock);
		ast_cli(a->fd, "%s (endpoint %s, ports uc %d/%d us %d)%s\n", l->name, l->endpoint,
			l->port_uc[0], l->port_uc[1], l->port_us, *l->imsi ? "" : ", no card yet: SIM sections not applied");
		for (o = 0; o < O_COUNT; o++)
			ast_cli(a->fd, "  %-14s %-32s %s\n", OPTS[o].name, l->opt[o], l->origin[o]);
		ast_mutex_unlock(&l->lock);
	}
	ast_rwlock_unlock(&lines_lock);
	return CLI_SUCCESS;
}

static struct ast_cli_entry cli[] = {
	AST_CLI_DEFINE(cli_show, "Show the IMS lines"),
	AST_CLI_DEFINE(cli_config, "Show the IMS lines' carrier options and their layers"),
};

static int ami_show(struct mansession *s, const struct message *m)
{
	const char *id = astman_get_header(m, "ActionID");
	char idtext[256] = "";
	int i;

	if (!ast_strlen_zero(id))
		snprintf(idtext, sizeof(idtext), "ActionID: %s\r\n", id);
	astman_send_listack(s, m, "IMS lines will follow", "start");
	ast_rwlock_rdlock(&lines_lock);
	for (i = 0; i < nlines; i++) {
		struct ims_line *l = lines[i];

		ast_mutex_lock(&l->lock);
		astman_append(s, "Event: IMSLine\r\n%sLine: %s\r\nEndpoint: %s\r\nState: %s\r\nDetail: %s\r\n"
			"InnerAddress: %s\r\nPCSCF: %s\r\nExpires: %d\r\n\r\n",
			idtext, l->name, l->endpoint, state_name(l->state), l->detail,
			l->inner, l->pcscf, l->state == LS_REGISTERED ? l->expires : 0);
		ast_mutex_unlock(&l->lock);
	}
	ast_rwlock_unlock(&lines_lock);
	astman_send_list_complete_start(s, m, "IMSLinesComplete", nlines);
	astman_send_list_complete_end(s);
	return 0;
}

/* ---- load / unload -------------------------------------------------------- */

static int load_config(void)
{
	struct ast_flags flags = { 0 };
	struct ast_config *cfg = ast_config_load(CONFIG_FILE, flags);
	const char *cat = NULL;
	struct ast_variable *v;
	int idx = 0;

	if (!cfg || cfg == CONFIG_STATUS_FILEINVALID) {
		ast_log(LOG_ERROR, "%s missing or invalid\n", CONFIG_FILE);
		return -1;
	}
	while ((cat = ast_category_browse(cfg, cat))) {
		struct ims_line *l;

		if (!strcasecmp(cat, "general")) {
			for (v = ast_variable_browse(cfg, cat); v; v = v->next)
				if (!strcasecmp(v->name, "socket"))
					ast_copy_string(ctl_path, v->value, sizeof(ctl_path));
			continue;
		}
		if (!strcasecmp(S_OR(ast_variable_retrieve(cfg, cat, "type"), ""), "sim")) {
			struct sim_ov *so;

			if (nsims >= MAX_SIMS) {
				ast_log(LOG_WARNING, "%s: more than %d SIM sections, [%s] ignored\n", CONFIG_FILE, MAX_SIMS, cat);
				continue;
			}
			so = &sims[nsims];
			memset(so, 0, sizeof(*so));
			ast_copy_string(so->name, cat, sizeof(so->name));
			for (v = ast_variable_browse(cfg, cat); v; v = v->next) {
				int o, known = 0;

				if (!strcasecmp(v->name, "type"))
					continue;
				if (!strcasecmp(v->name, "imsi")) {
					ast_copy_string(so->imsi, v->value, sizeof(so->imsi));
					continue;
				}
				if (!strcasecmp(v->name, "iccid")) {
					ast_copy_string(so->iccid, v->value, sizeof(so->iccid));
					continue;
				}
				for (o = 0; o < O_COUNT; o++)
					known |= !strcasecmp(v->name, OPTS[o].name);
				if (!known) {
					ast_log(LOG_WARNING, "%s [%s]: %s cannot be set per SIM\n", CONFIG_FILE, cat, v->name);
					continue;
				}
				ast_variable_list_append(&so->vars, ast_variable_new(v->name, v->value, CONFIG_FILE));
			}
			if ((*so->imsi && strspn(so->imsi, "0123456789") != strlen(so->imsi))
			    || (*so->iccid && strspn(so->iccid, "0123456789") != strlen(so->iccid))
			    || (!*so->imsi && !*so->iccid)) {
				ast_log(LOG_ERROR, "%s [%s]: a SIM section needs imsi or iccid (digits, a prefix)\n",
					CONFIG_FILE, cat);
				ast_variables_destroy(so->vars);
				so->vars = NULL;
				continue;
			}
			nsims++;
			continue;
		}
		if (nlines >= MAX_LINES) {
			ast_log(LOG_WARNING, "%s: more than %d lines, [%s] ignored\n", CONFIG_FILE, MAX_LINES, cat);
			continue;
		}
		l = ast_calloc(1, sizeof(*l));
		if (!l)
			break;
		ast_copy_string(l->name, cat, sizeof(l->name));
		snprintf(l->endpoint, sizeof(l->endpoint), "ims-%s", cat);
		l->port_uc[0] = 5062 + 10 * idx;
		l->port_us = 5064 + 10 * idx;
		l->port_uc[1] = 5066 + 10 * idx;
		for (v = ast_variable_browse(cfg, cat); v; v = v->next) {
			int o, layered = 0;

			for (o = 0; o < O_COUNT; o++)
				layered |= !strcasecmp(v->name, OPTS[o].name);
			if (layered)
				ast_variable_list_append(&l->vars, ast_variable_new(v->name, v->value, CONFIG_FILE));
			else if (!strcasecmp(v->name, "endpoint"))
				ast_copy_string(l->endpoint, v->value, sizeof(l->endpoint));
			else if (!strcasecmp(v->name, "exten"))
				ast_copy_string(l->exten, v->value, sizeof(l->exten));
			else if (!strcasecmp(v->name, "port_us"))
				l->port_us = atoi(v->value);
			else if (!strcasecmp(v->name, "port_uc"))
				l->port_uc[0] = atoi(v->value);
			else if (!strcasecmp(v->name, "port_uc2"))
				l->port_uc[1] = atoi(v->value);
			else
				ast_log(LOG_WARNING, "%s [%s]: unknown option %s\n", CONFIG_FILE, cat, v->name);
		}
		if (l->port_us <= 0 || l->port_uc[0] <= 0 || l->port_uc[1] <= 0
		    || l->port_uc[0] == l->port_us || l->port_uc[1] == l->port_us
		    || l->port_uc[0] == l->port_uc[1]) {
			ast_log(LOG_ERROR, "%s [%s]: the three ports must differ\n", CONFIG_FILE, cat);
			ast_variables_destroy(l->vars);
			ast_free(l);
			continue;
		}
		ast_mutex_init(&l->lock);
		ast_cond_init(&l->cond, NULL);
		l->cur = -1;
		l->fd_us = l->sa[0].fd_uc = l->sa[1].fd_uc = -1;
		l->thread = AST_PTHREADT_NULL;
		lines[nlines++] = l;
		idx++;
	}
	ast_config_destroy(cfg);
	/* the layers without a card yet: line and defaults; the SIM sections
	 * come with the identity (load_identity) */
	for (idx = 0; idx < nlines; idx++)
		resolve_opts(lines[idx], "", "");
	return 0;
}

static void stop_lines(void)
{
	int i;

	for (i = 0; i < nlines; i++) {
		struct ims_line *l = lines[i];

		ast_mutex_lock(&l->lock);
		l->stop = 1;
		ast_cond_broadcast(&l->cond);
		ast_mutex_unlock(&l->lock);
	}
	for (i = 0; i < nlines; i++) {
		struct ims_line *l = lines[i];

		if (l->thread != AST_PTHREADT_NULL)
			pthread_join(l->thread, NULL);
	}
}

static void free_lines(void)
{
	ast_rwlock_wrlock(&lines_lock);
	while (nlines > 0) {
		struct ims_line *l = lines[--nlines];

		lines[nlines] = NULL;
		ast_variables_destroy(l->vars);
		ast_mutex_destroy(&l->lock);
		ast_cond_destroy(&l->cond);
		ast_free(l);
	}
	while (nsims > 0) {
		ast_variables_destroy(sims[--nsims].vars);
		sims[nsims].vars = NULL;
	}
	ast_rwlock_unlock(&lines_lock);
}

static int unload_module(void)
{
	ast_manager_unregister("IMSShowLines");
	ast_cli_unregister_multiple(cli, ARRAY_LEN(cli));
	stop_lines();
	ast_sip_session_unregister_supplement(&ims_supplement);
	ast_sip_unregister_endpoint_identifier(&ims_identifier);
	ast_sip_unregister_service(&ims_copy_module);
	ast_sip_unregister_service(&ims_module);
	free_lines();
	ast_rwlock_destroy(&lines_lock);
	return 0;
}

static int load_module(void)
{
	int i;

	ast_rwlock_init(&lines_lock);
	if (load_config()) {
		ast_rwlock_destroy(&lines_lock);
		return AST_MODULE_LOAD_DECLINE;
	}
	if (ast_sip_register_service(&ims_module) || ast_sip_register_service(&ims_copy_module)) {
		ast_log(LOG_ERROR, "could not register the pjsip modules\n");
		ast_sip_unregister_service(&ims_module);
		free_lines();
		ast_rwlock_destroy(&lines_lock);
		return AST_MODULE_LOAD_DECLINE;
	}
	ast_sip_register_endpoint_identifier(&ims_identifier);
	ast_sip_session_register_supplement(&ims_supplement);
	ast_cli_register_multiple(cli, ARRAY_LEN(cli));
	ast_manager_register("IMSShowLines", EVENT_FLAG_SYSTEM | EVENT_FLAG_REPORTING, ami_show,
		"Show the IMS lines");
	for (i = 0; i < nlines; i++)
		if (ast_pthread_create_background(&lines[i]->thread, NULL, line_thread, lines[i])) {
			ast_log(LOG_ERROR, "[%s] could not start the line's thread\n", lines[i]->name);
			lines[i]->thread = AST_PTHREADT_NULL;
		}
	return AST_MODULE_LOAD_SUCCESS;
}

AST_MODULE_INFO(ASTERISK_GPL_KEY, AST_MODFLAG_LOAD_ORDER, "IMS line (VoWiFi) for PJSIP",
	.support_level = AST_MODULE_SUPPORT_EXTENDED,
	.load = load_module,
	.unload = unload_module,
	.load_pri = AST_MODPRI_APP_DEPEND,
	.requires = "res_pjsip,res_pjsip_session",
);
