/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 André Valentin <avalentin@marcant.net> */
/* A line's VoWiFi tunnel over vici (tunnel.h). */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/stat.h>

#include <linux/netlink.h>

#include "log.h"
#include "netns.h"
#include "nl.h"
#include "rtnl.h"
#include "tunnel.h"
#include "xfrm.h"

#define CONNECT_TIMEOUT_S 90
#define BACKOFF_MIN_S 10
#define BACKOFF_MAX_S 300
#define VICI_RETRY_S 5
#define XFRM_MTU 1400

/* the identities, kept for loading the connection anew before each attempt */
static struct card_identity ids[CONF_MAX_LINES];
static int id_known[CONF_MAX_LINES];

static void set_err(struct tunnel *t, const char *what, int e)
{
	if (e)
		snprintf(t->err, sizeof(t->err), "%s: %s", what, strerror(-e));
	else
		snprintf(t->err, sizeof(t->err), "%s", what);
}

void tunnels_init(struct tunnels *ts, const struct conf *c)
{
	memset(ts, 0, sizeof(*ts));
	ts->n = c->n_lines;
	ts->conf = c;
	ts->vici_path = c->vici;
	ts->pcscf_dir = c->pcscf_dir;
	ts->netns_dir = c->netns_dir;
	ts->cmd = ts->ev = ts->rt_host = ts->xf_host = -1;
	for (int i = 0; i < ts->n; i++) {
		struct tunnel *t = &ts->t[i];

		t->index = i;
		t->conf = &c->lines[i];
		t->nsfd = t->rt_ns = t->xf_ns = t->init_fd = -1;
		t->if_id = TUNNEL_IF_ID_BASE + (uint32_t)i;
		snprintf(t->conn, sizeof(t->conn), "asterisk-ims%d", i);
		snprintf(t->ns, sizeof(t->ns), "ims-%s", t->conf->name);
		snprintf(t->ifname, sizeof(t->ifname), "ims%d", i);
		t->state = T_OFF;
		t->backoff = BACKOFF_MIN_S;
		memset(&ids[i], 0, sizeof(ids[i]));
		id_known[i] = 0;
	}
}

/* --- the network ------------------------------------------------------- */

static int net_setup(struct tunnels *ts, struct tunnel *t)
{
	int idx, rc;

	if (t->net_ok)
		return 0;
	mkdir(ts->netns_dir, 0755);
	if (t->nsfd < 0) {
		t->nsfd = netns_open(ts->netns_dir, t->ns);
		if (t->nsfd < 0) {
			rc = netns_create(ts->netns_dir, t->ns);
			if (rc && rc != -EEXIST) {
				set_err(t, "netns", rc);
				return rc;
			}
			t->nsfd = netns_open(ts->netns_dir, t->ns);
			if (t->nsfd < 0) {
				set_err(t, "netns", t->nsfd);
				return t->nsfd;
			}
		}
	}
	if (t->rt_ns < 0) {
		t->rt_ns = netns_nl_open(t->nsfd, NETLINK_ROUTE);
		if (t->rt_ns < 0) {
			set_err(t, "netlink in the netns", t->rt_ns);
			return t->rt_ns;
		}
		idx = rtnl_link_index(t->rt_ns, "lo");
		if (idx > 0)
			rtnl_link_set(t->rt_ns, idx, true, 0);
	}

	/* the XFRM interface: in the line's netns already (a restart of ours),
	 * or made here and moved there */
	idx = rtnl_link_index(t->rt_ns, t->ifname);
	if (idx <= 0) {
		idx = rtnl_link_index(ts->rt_host, t->ifname);
		if (idx > 0)
			rtnl_link_del(ts->rt_host, idx);
		rc = rtnl_xfrm_add(ts->rt_host, t->ifname, t->if_id, 0);
		if (rc) {
			set_err(t, "xfrm interface", rc);
			return rc;
		}
		idx = rtnl_link_index(ts->rt_host, t->ifname);
		rc = idx > 0 ? rtnl_link_set_netns(ts->rt_host, idx, t->nsfd) : idx;
		if (rc) {
			set_err(t, "moving the xfrm interface", rc);
			return rc;
		}
		idx = rtnl_link_index(t->rt_ns, t->ifname);
	}
	/* the ePDG sends router advertisements through the tunnel: the inner
	 * address is the IKE virtual IP alone, no SLAAC address or RA route
	 * next to it (the kernel would pick it as the source of unbound
	 * sockets), and no privacy (temporary) addresses either. Before the
	 * link goes up, so no RA is taken in between */
	if (idx > 0) {
		static const char *const keys[] = { "accept_ra", "autoconf", "use_tempaddr" };
		static const char *const ifs[] = { "default", NULL };
		char path[96];
		unsigned k, i;

		for (i = 0; i < 2; i++)
			for (k = 0; k < sizeof(keys) / sizeof(keys[0]); k++) {
				snprintf(path, sizeof(path), "net/ipv6/conf/%s/%s",
					 ifs[i] ? ifs[i] : t->ifname, keys[k]);
				rc = netns_sysctl(t->nsfd, path, "0");
				if (rc)
					logmsg("[%s] sysctl %s: %s", t->conf->name, path, strerror(-rc));
			}
		/* a netns that outlived us may hold what an RA brought before */
		rc = rtnl_flush_ra6(t->rt_ns, idx);
		if (rc > 0)
			logmsg("[%s] removed %d address(es)/route(s) from router advertisements",
			       t->conf->name, rc);
		else if (rc < 0)
			logmsg("[%s] flushing RA addresses: %s", t->conf->name, strerror(-rc));
	}
	rc = idx > 0 ? rtnl_link_set(t->rt_ns, idx, true, XFRM_MTU) : idx;
	if (rc) {
		set_err(t, "xfrm interface up", rc);
		return rc;
	}
	/* what a crash of ours left behind: the netns (a bind mount) outlives
	 * us with its sec-agree SAs and policies, and the host keeps their
	 * inbound policies; the line's netns holds only ours */
	if (t->xf_ns < 0)
		t->xf_ns = netns_nl_open(t->nsfd, NETLINK_XFRM);
	if (ts->xf_host < 0)
		ts->xf_host = nl_open(NETLINK_XFRM);
	if (t->xf_ns < 0 || ts->xf_host < 0) {
		rc = t->xf_ns < 0 ? t->xf_ns : ts->xf_host;
		if (t->xf_ns < 0)
			t->xf_ns = -1;
		if (ts->xf_host < 0)
			ts->xf_host = -1;
		set_err(t, "xfrm netlink", rc);
		return rc;
	}
	rc = xfrm_flush(t->xf_ns);
	if (rc)
		logmsg("[%s] flushing the netns' xfrm state: %s", t->conf->name, strerror(-rc));
	rc = xfrm_policy_flush_ours(ts->xf_host, t->if_id, SECAGREE_PRIORITY);
	if (rc > 0)
		logmsg("[%s] %d sec-agree host policies of an earlier run removed", t->conf->name, rc);
	else if (rc < 0) {
		logmsg("[%s] host sec-agree policies: %s", t->conf->name, strerror(-rc));
		/* the rest of the dump may still be queued: a fresh socket */
		close(ts->xf_host);
		ts->xf_host = -1;
	}
	t->net_ok = 1;
	logmsg("[%s] netns %s, %s (if_id %u)", t->conf->name, t->ns, t->ifname, t->if_id);
	return 0;
}

int tunnels_net_setup(struct tunnels *ts)
{
	int rc = 0;

	if (ts->rt_host < 0) {
		ts->rt_host = nl_open(NETLINK_ROUTE);
		if (ts->rt_host < 0) {
			logmsg("netlink: %s", strerror(-ts->rt_host));
			return ts->rt_host;
		}
	}
	for (int i = 0; i < ts->n; i++) {
		int r = net_setup(ts, &ts->t[i]);

		if (r) {
			logmsg("[%s] %s", ts->t[i].conf->name, ts->t[i].err);
			rc = r;
		}
	}
	return rc;
}

static void addr_apply(struct tunnel *t, int add)
{
	union ims_addr a;
	int idx = rtnl_link_index(t->rt_ns, t->ifname), rc;

	if (idx <= 0)
		return;
	if (t->vip4[0] && ims_addr_parse(t->vip4, &a) == AF_INET) {
		rc = add ? rtnl_addr_add(t->rt_ns, idx, AF_INET, &a, 32)
		         : rtnl_addr_del(t->rt_ns, idx, AF_INET, &a, 32);
		if (rc && rc != -EEXIST && rc != -EADDRNOTAVAIL)
			logmsg("[%s] address %s: %s", t->conf->name, add ? "add" : "del", strerror(-rc));
		if (add) {
			rc = rtnl_route_add(t->rt_ns, AF_INET, NULL, 0, NULL, idx, 0);
			if (rc && rc != -EEXIST)
				logmsg("[%s] IPv4 default route: %s", t->conf->name, strerror(-rc));
		}
	}
	if (t->vip6[0] && ims_addr_parse(t->vip6, &a) == AF_INET6) {
		rc = add ? rtnl_addr_add(t->rt_ns, idx, AF_INET6, &a, 128)
		         : rtnl_addr_del(t->rt_ns, idx, AF_INET6, &a, 128);
		if (rc && rc != -EEXIST && rc != -EADDRNOTAVAIL)
			logmsg("[%s] address %s: %s", t->conf->name, add ? "add" : "del", strerror(-rc));
		if (add) {
			rc = rtnl_route_add(t->rt_ns, AF_INET6, NULL, 0, NULL, idx, 0);
			if (rc && rc != -EEXIST)
				logmsg("[%s] IPv6 default route: %s", t->conf->name, strerror(-rc));
		}
	}
}

/* --- vici -------------------------------------------------------------- */

static void vici_lost(struct tunnels *ts, const char *why);

static int request(struct tunnels *ts, const char *cmd, struct vici_msg *m, const char **errmsg,
	struct vici_node **keep)
{
	struct vici_node *resp = NULL;
	int rc, ok;

	*errmsg = NULL;
	if (keep)
		*keep = NULL;
	if (ts->cmd < 0)
		return -ENOTCONN;
	rc = vici_request(ts->cmd, cmd, m, &resp);
	if (rc) {
		vici_lost(ts, cmd);
		return rc;
	}
	{
		/* charon's errmsg, copied: resp may be freed below */
		static char msg[160];
		const char *e = NULL;

		ok = vici_ok(resp, &e);
		msg[0] = 0;
		if (e)
			snprintf(msg, sizeof(msg), "%s", e);
		*errmsg = msg[0] ? msg : NULL;
	}
	if (keep)
		*keep = resp;
	else
		vici_node_free(resp);
	return ok ? 0 : -EIO;
}

static void list_add(struct vici_msg *m, const char *name, const char *csv)
{
	char buf[512], *tok, *save = NULL;

	snprintf(buf, sizeof(buf), "%s", csv);
	vm_list(m, name);
	for (tok = strtok_r(buf, ", ", &save); tok; tok = strtok_r(NULL, ", ", &save))
		vm_item(m, tok);
	vm_list_end(m);
}

static void mnc3(const struct card_identity *id, char mcc[4], char mnc[4])
{
	int n = id->mnc_digits == 3 ? 3 : 2;

	memcpy(mcc, id->imsi, 3);
	mcc[3] = 0;
	if (n == 3) {
		memcpy(mnc, id->imsi + 3, 3);
	} else {
		mnc[0] = '0';
		memcpy(mnc + 1, id->imsi + 3, 2);
	}
	mnc[3] = 0;
}

void tunnel_epdg_name(const struct conf *c, const struct line_conf *lc, const struct card_identity *id,
                      char *out, size_t len)
{
	char mcc[4], mnc[4];
	struct tunnel_eff e;

	conf_tunnel_effective(c, lc, id->imsi, id->iccid, &e);
	if (e.epdg[0]) {
		snprintf(out, len, "%s", e.epdg);
		return;
	}
	mnc3(id, mcc, mnc);
	snprintf(out, len, "epdg.epc.mnc%s.mcc%s.pub.3gppnetwork.org", mnc, mcc);
}

static int load_conn(struct tunnels *ts, struct tunnel *t)
{
	const struct line_conf *lc = t->conf;
	const struct card_identity *id = &ids[t->index];
	char mcc[4], mnc[4], nai[96];
	const char *errmsg;
	struct vici_msg m;
	struct tunnel_eff e;
	int rc;

	conf_tunnel_effective(ts->conf, lc, id->imsi, id->iccid, &e);
	mnc3(id, mcc, mnc);
	snprintf(nai, sizeof(nai), "0%s@nai.epc.mnc%s.mcc%s.3gppnetwork.org", id->imsi, mnc, mcc);
	tunnel_epdg_name(ts->conf, lc, id, t->epdg, sizeof(t->epdg));

	vm_init(&m);
	vm_section(&m, t->conn);
	vm_kv(&m, "version", "2");
	list_add(&m, "remote_addrs", t->epdg);
	list_add(&m, "vips", "0.0.0.0, ::");
	vm_kvf(&m, "if_id_in", "%u", t->if_id);
	vm_kvf(&m, "if_id_out", "%u", t->if_id);
	vm_kv(&m, "encap", "yes");
	vm_kv(&m, "mobike", "no");
	vm_kvf(&m, "dpd_delay", "%ds", e.dpd_s);
	vm_kv(&m, "rekey_time", "0s");
	vm_kv(&m, "unique", "replace");
	vm_kv(&m, "send_certreq", "no");
	list_add(&m, "proposals", e.ike_proposals);
	vm_section(&m, "local");
	vm_kv(&m, "auth", "eap-aka");
	vm_kv(&m, "id", nai);
	vm_kv(&m, "eap_id", nai);
	vm_end(&m);
	vm_section(&m, "remote");
	vm_kv(&m, "auth", "eap-aka");
	vm_kv(&m, "id", e.apn);
	vm_end(&m);
	vm_section(&m, "children");
	vm_section(&m, "ims");
	list_add(&m, "local_ts", "0.0.0.0/0, ::/0");
	list_add(&m, "remote_ts", "0.0.0.0/0, ::/0");
	vm_kv(&m, "mode", "tunnel");
	vm_kv(&m, "rekey_time", "0s");
	vm_kv(&m, "dpd_action", "clear");
	vm_kv(&m, "close_action", "none");
	if (e.esp_proposals[0])
		list_add(&m, "esp_proposals", e.esp_proposals);
	vm_end(&m);
	vm_end(&m);
	vm_end(&m);
	explicit_bzero(nai, sizeof(nai));

	rc = request(ts, "load-conn", &m, &errmsg, NULL);
	vm_free(&m);
	if (rc)
		set_err(t, errmsg ? errmsg : "load-conn failed", errmsg ? 0 : rc);
	return rc;
}

static void terminate(struct tunnels *ts, struct tunnel *t, int wait_ms)
{
	const char *errmsg;
	struct vici_msg m;

	vm_init(&m);
	vm_kv(&m, "ike", t->conn);
	vm_kvf(&m, "timeout", "%d", wait_ms);
	request(ts, "terminate", &m, &errmsg, NULL);
	vm_free(&m);
}

static void init_close(struct tunnel *t)
{
	if (t->init_fd >= 0)
		close(t->init_fd);
	t->init_fd = -1;
}

/*
 * Does the ePDG resolve to an address we could reach? The 3GPP FQDN of a
 * network without a public ePDG resolves to 127.0.0.1 under
 * pub.3gppnetwork.org (901/28, 2026-12-19): charon would talk to itself.
 * 0, or -1 with the reason in err.
 */
int tunnel_epdg_check(const char *epdg, char *err, size_t len)
{
	struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_DGRAM }, *res, *r;
	int rc, good = 0;

	rc = getaddrinfo(epdg, NULL, &hints, &res);
	if (rc) {
		snprintf(err, len, "the ePDG %s does not resolve: %s", epdg, gai_strerror(rc));
		return -1;
	}
	for (r = res; r && !good; r = r->ai_next) {
		if (r->ai_family == AF_INET) {
			uint32_t a = ntohl(((struct sockaddr_in *)r->ai_addr)->sin_addr.s_addr);

			good = (a >> 24) != 127 && a != 0;
		} else if (r->ai_family == AF_INET6) {
			const struct in6_addr *a = &((struct sockaddr_in6 *)r->ai_addr)->sin6_addr;

			good = !IN6_IS_ADDR_LOOPBACK(a) && !IN6_IS_ADDR_UNSPECIFIED(a);
		}
	}
	freeaddrinfo(res);
	if (!good) {
		snprintf(err, len, "the ePDG %s resolves only to loopback: the network "
			"has no public ePDG (set epdg = for the line)", epdg);
		return -1;
	}
	return 0;
}

static int epdg_usable(struct tunnel *t)
{
	return tunnel_epdg_check(t->epdg, t->err, sizeof(t->err));
}

static void go_wait(struct tunnel *t, time_t now)
{
	t->state = T_WAIT;
	t->next = now + (time_t)t->backoff;
	t->backoff = t->backoff * 2 > BACKOFF_MAX_S ? BACKOFF_MAX_S : t->backoff * 2;
}

/* the sec-agree sets go with the tunnel: their addresses are gone */
static void secagree_drop(struct tunnels *ts, struct tunnel *t)
{
	struct secagree_nl nl = { .xf_ns = t->xf_ns, .xf_host = ts->xf_host, .if_id = t->if_id };
	int n = 0;

	for (int k = 0; k < SECAGREE_SLOTS; k++) {
		if (t->sa[k].state == SA_NONE)
			continue;
		if (nl.xf_ns >= 0 && nl.xf_host >= 0)
			secagree_clear(&nl, &t->sa[k]);
		memset(&t->sa[k], 0, sizeof(t->sa[k]));
		n++;
	}
	if (n)
		logmsg("[%s] sec-agree: %d set(s) removed", t->conf->name, n);
}

static void down(struct tunnels *ts, struct tunnel *t, const char *why)
{
	time_t now = time(NULL);

	if (t->state == T_OFF || t->state == T_WAIT)
		return;
	secagree_drop(ts, t);
	if (t->state == T_UP)
		addr_apply(t, 0);
	logmsg("[%s] tunnel down: %s; next attempt in %u s", t->conf->name, why, t->backoff);
	set_err(t, why, 0);
	t->vip4[0] = t->vip6[0] = 0;
	t->n_pcscf = 0;
	t->ike_uid = 0;
	t->since = now;
	init_close(t);
	go_wait(t, now);
	/* whatever charon still has of it goes too */
	terminate(ts, t, -1);
}

static void start(struct tunnels *ts, struct tunnel *t, time_t now)
{
	const char *errmsg;
	struct vici_msg m;
	int rc;

	if (!id_known[t->index]) {
		t->state = T_OFF;
		return;
	}
	if (!t->net_ok && net_setup(ts, t)) {
		logmsg("[%s] %s", t->conf->name, t->err);
		go_wait(t, now);
		return;
	}
	/* anew before each attempt: epdg-idr relaxes the IDr of a loaded peer
	 * config for good (wwand-ims: Vodafone DE refuses a request without) */
	if (load_conn(ts, t)) {
		logmsg("[%s] %s", t->conf->name, t->err);
		go_wait(t, now);
		return;
	}
	if (epdg_usable(t)) {
		logmsg("[%s] %s", t->conf->name, t->err);
		t->backoff = BACKOFF_MAX_S;    /* not a matter of seconds */
		go_wait(t, now);
		return;
	}
	/* on a connection of its own: charon answers when the attempt is over
	 * (or after the timeout); we poll for it */
	init_close(t);
	t->init_fd = vici_connect(ts->vici_path);
	if (t->init_fd < 0) {
		set_err(t, "vici", t->init_fd);
		t->init_fd = -1;
		go_wait(t, now);
		return;
	}
	vm_init(&m);
	vm_kv(&m, "child", "ims");
	vm_kv(&m, "ike", t->conn);
	vm_kvf(&m, "timeout", "%d", (CONNECT_TIMEOUT_S - 5) * 1000);
	vm_kv(&m, "init-limits", "no");
	rc = vici_send(t->init_fd, VICI_CMD_REQUEST, "initiate", &m);
	vm_free(&m);
	(void)errmsg;
	if (rc) {
		set_err(t, "initiate", rc);
		logmsg("[%s] %s", t->conf->name, t->err);
		init_close(t);
		go_wait(t, now);
		return;
	}
	logmsg("[%s] initiating %s to %s", t->conf->name, t->conn, t->epdg);
	t->state = T_CONNECTING;
	t->since = now;
	t->next = now + CONNECT_TIMEOUT_S;
	t->err[0] = 0;
}

static struct tunnel *by_conn(struct tunnels *ts, const char *name)
{
	for (int i = 0; i < ts->n; i++)
		if (!strcmp(ts->t[i].conn, name))
			return &ts->t[i];
	return NULL;
}

static void read_pcscf(struct tunnels *ts, struct tunnel *t)
{
	char path[512], line[INET6_ADDRSTRLEN + 2];
	FILE *f;

	t->n_pcscf = 0;
	snprintf(path, sizeof(path), "%s/%s-%u", ts->pcscf_dir, t->conn, t->ike_uid);
	f = fopen(path, "re");
	if (!f) {
		logmsg("[%s] no P-CSCF from the ePDG (%s)", t->conf->name, path);
		return;
	}
	while (t->n_pcscf < TUNNEL_MAX_PCSCF && fgets(line, sizeof(line), f)) {
		union ims_addr a;

		line[strcspn(line, "\r\n")] = 0;
		if (strlen(line) < INET6_ADDRSTRLEN && ims_addr_parse(line, &a) > 0)
			memcpy(t->pcscf[t->n_pcscf++], line, strlen(line) + 1);
	}
	fclose(f);
}

/* an IKE_SA section with an installed CHILD_SA: the tunnel is up */
static void up(struct tunnels *ts, struct tunnel *t, const struct vici_node *ike)
{
	const char *uid = vn_get(ike, "uniqueid");
	struct vici_node *vips = vn_child(ike, "local-vips");
	char list[TUNNEL_MAX_PCSCF * (INET6_ADDRSTRLEN + 1)] = "";

	if (t->state == T_UP && uid && strtoul(uid, NULL, 10) == t->ike_uid)
		return;
	if (t->state == T_UP) {
		/* a new IKE_SA: the old addresses and their SAs go */
		secagree_drop(ts, t);
		addr_apply(t, 0);
	}
	t->ike_uid = uid ? (uint32_t)strtoul(uid, NULL, 10) : 0;
	t->vip4[0] = t->vip6[0] = 0;
	for (struct vici_node *v = vips ? vips->child : NULL; v; v = v->next) {
		union ims_addr a;
		int fam = v->value ? ims_addr_parse(v->value, &a) : -1;

		if (fam == AF_INET && !t->vip4[0])
			snprintf(t->vip4, sizeof(t->vip4), "%s", v->value);
		else if (fam == AF_INET6 && !t->vip6[0])
			snprintf(t->vip6, sizeof(t->vip6), "%s", v->value);
	}
	read_pcscf(ts, t);
	addr_apply(t, 1);
	t->state = T_UP;
	t->since = time(NULL);
	t->backoff = BACKOFF_MIN_S;
	t->err[0] = 0;
	for (int i = 0; i < t->n_pcscf; i++) {
		strcat(list, i ? "," : "");
		strcat(list, t->pcscf[i]);
	}
	logmsg("[%s] tunnel up: IKE_SA %u, inner %s%s%s, P-CSCF %s", t->conf->name, t->ike_uid,
		t->vip4[0] ? t->vip4 : "-", t->vip6[0] ? " " : "", t->vip6, list[0] ? list : "none");
}

/* an IKE_SA with an installed CHILD_SA named ims (list-sa, child-updown) */
static int child_installed(const struct vici_node *ike)
{
	struct vici_node *cs = vn_child(ike, "child-sas");

	for (struct vici_node *c = cs ? cs->child : NULL; c; c = c->next) {
		const char *name = vn_get(c, "name"), *state = vn_get(c, "state");

		if (name && !strcmp(name, "ims") && state && !strcmp(state, "INSTALLED"))
			return 1;
	}
	return 0;
}

/* list-sa events while we adopt what charon has (a restart of ours) */
static void on_list_sa(void *arg, const char *event, struct vici_node *msg)
{
	struct tunnels *ts = arg;

	if (strcmp(event, "list-sa"))
		return;
	for (struct vici_node *ike = msg->child; ike; ike = ike->next) {
		struct tunnel *t = ike->type == VN_SECTION ? by_conn(ts, ike->name) : NULL;
		const char *state = vn_get(ike, "state");

		if (t && id_known[t->index] && state && !strcmp(state, "ESTABLISHED") &&
		    child_installed(ike)) {
			logmsg("[%s] adopting the established %s", t->conf->name, t->conn);
			up(ts, t, ike);
		}
	}
}

static void adopt(struct tunnels *ts)
{
	struct vici_node *resp = NULL;
	struct vici_msg m;

	vm_init(&m);
	vm_kv(&m, "noblock", "yes");
	if (vici_request_cb(ts->cmd, "list-sas", &m, on_list_sa, ts, &resp))
		vici_lost(ts, "list-sas");
	vici_node_free(resp);
	vm_free(&m);
}

static int vici_up(struct tunnels *ts)
{
	static const char *events[] = { "ike-updown", "child-updown", "ike-rekey" };
	int rc;

	ts->cmd = vici_connect(ts->vici_path);
	if (ts->cmd < 0)
		return ts->cmd;
	ts->ev = vici_connect(ts->vici_path);
	if (ts->ev < 0) {
		rc = ts->ev;
		close(ts->cmd);
		ts->cmd = ts->ev = -1;
		return rc;
	}
	for (size_t i = 0; i < sizeof(events) / sizeof(events[0]); i++) {
		rc = vici_register(ts->ev, events[i]);
		if (rc) {
			logmsg("vici: registering %s: %s", events[i], strerror(-rc));
			vici_lost(ts, "register");
			return rc;
		}
	}
	/* list-sa is streamed on the command connection during list-sas */
	rc = vici_register(ts->cmd, "list-sa");
	if (rc) {
		vici_lost(ts, "register list-sa");
		return rc;
	}
	logmsg("vici: connected to charon (%s)", ts->vici_path);
	adopt(ts);
	return 0;
}

static void vici_lost(struct tunnels *ts, const char *why)
{
	time_t now = time(NULL);

	if (ts->cmd < 0 && ts->ev < 0)
		return;
	logmsg("vici: connection to charon lost (%s)", why);
	if (ts->cmd >= 0)
		close(ts->cmd);
	if (ts->ev >= 0)
		close(ts->ev);
	ts->cmd = ts->ev = -1;
	ts->vici_retry = now + VICI_RETRY_S;
	/* charon gone or restarted: its tunnel SAs are gone; the sec-agree
	 * sets are ours and go here, their addresses with them */
	for (int i = 0; i < ts->n; i++) {
		struct tunnel *t = &ts->t[i];

		if (t->state == T_UP) {
			secagree_drop(ts, t);
			addr_apply(t, 0);
		}
		if (t->state == T_UP || t->state == T_CONNECTING) {
			set_err(t, "charon gone", 0);
			t->vip4[0] = t->vip6[0] = 0;
			t->n_pcscf = 0;
			t->ike_uid = 0;
			t->state = T_WAIT;
			t->next = now + VICI_RETRY_S;
		}
	}
}

/* --- the public part --------------------------------------------------- */

void tunnel_identity(struct tunnels *ts, int i, const struct card_identity *id)
{
	struct tunnel *t = &ts->t[i];
	int changed = !id_known[i] || strcmp(ids[i].imsi, id->imsi) || ids[i].mnc_digits != id->mnc_digits;

	ids[i] = *id;
	id_known[i] = 1;
	if (changed && (t->state == T_UP || t->state == T_CONNECTING)) {
		down(ts, t, "the card changed");
		t->next = time(NULL);          /* at once, with the new identity */
	}
	if (t->state == T_OFF) {
		t->state = T_WAIT;
		t->next = time(NULL);
	}
}

void tunnel_drop(struct tunnels *ts, int i, const char *why)
{
	struct tunnel *t = &ts->t[i];

	explicit_bzero(&ids[i], sizeof(ids[i]));
	id_known[i] = 0;
	if (t->state == T_UP || t->state == T_CONNECTING)
		down(ts, t, why);
	t->state = T_OFF;
}

int tunnels_tick(struct tunnels *ts, time_t now)
{
	time_t next = now + 3600;

	if (ts->cmd < 0) {
		if (now >= ts->vici_retry && vici_up(ts) < 0) {
			if (!ts->vici_retry)
				logmsg("vici: charon not reachable at %s; retrying every %d s",
					ts->vici_path, VICI_RETRY_S);
			ts->vici_retry = now + VICI_RETRY_S;
		}
		if (ts->cmd < 0)
			next = ts->vici_retry;
	}
	for (int i = 0; i < ts->n; i++) {
		struct tunnel *t = &ts->t[i];

		if (ts->cmd >= 0 && t->state == T_WAIT && now >= t->next)
			start(ts, t, now);
		else if (t->state == T_CONNECTING && now >= t->next)
			down(ts, t, "no tunnel within 90 s");
		if ((t->state == T_WAIT || t->state == T_CONNECTING) && t->next < next)
			next = t->next;
	}
	return next <= now ? 0 : (int)((next - now) * 1000);
}

int tunnels_poll_fds(const struct tunnels *ts, struct pollfd *p, int max)
{
	int n = 0;

	if (ts->ev >= 0 && n < max)
		p[n++] = (struct pollfd){ .fd = ts->ev, .events = POLLIN };
	for (int i = 0; i < ts->n && n < max; i++)
		if (ts->t[i].init_fd >= 0)
			p[n++] = (struct pollfd){ .fd = ts->t[i].init_fd, .events = POLLIN };
	return n;
}

/* the answer to a tunnel's initiate */
static void on_initiated(struct tunnels *ts, struct tunnel *t)
{
	struct vici_node *resp = NULL;
	const char *e = NULL;
	char why[160];
	uint8_t type, *p;
	char name[256];
	size_t len;
	int rc;

	rc = vici_recv(t->init_fd, &type, name, &p, &len);
	if (rc) {
		init_close(t);
		if (t->state == T_CONNECTING)
			down(ts, t, "initiate: the vici connection broke");
		return;
	}
	if (type == VICI_EVENT) {      /* not registered for any: ignore */
		free(p);
		return;
	}
	if (type == VICI_CMD_RESPONSE)
		resp = vici_parse(p, len);
	free(p);
	init_close(t);
	if (resp && vici_ok(resp, &e)) {
		vici_node_free(resp);
		return;                     /* child-updown says up (or did) */
	}
	snprintf(why, sizeof(why), "initiate: %s", e ? e : "failed");
	vici_node_free(resp);
	if (t->state == T_CONNECTING)
		down(ts, t, why);
}

static void on_event(struct tunnels *ts);

void tunnels_on_poll(struct tunnels *ts, const struct pollfd *p, int n)
{
	for (int k = 0; k < n; k++) {
		if (!(p[k].revents & (POLLIN | POLLHUP | POLLERR)))
			continue;
		if (p[k].fd == ts->ev) {
			on_event(ts);
			continue;
		}
		for (int i = 0; i < ts->n; i++)
			if (ts->t[i].init_fd >= 0 && ts->t[i].init_fd == p[k].fd)
				on_initiated(ts, &ts->t[i]);
	}
}

static void on_event(struct tunnels *ts)
{
	struct vici_node *msg;
	uint8_t type, *p;
	char name[256];
	size_t len;
	int rc;

	rc = vici_recv(ts->ev, &type, name, &p, &len);
	if (rc) {
		vici_lost(ts, "event");
		return;
	}
	if (type != VICI_EVENT) {
		free(p);
		return;
	}
	msg = vici_parse(p, len);
	free(p);
	if (!msg)
		return;

	if (!strcmp(name, "ike-updown") || !strcmp(name, "child-updown")) {
		const char *u = vn_get(msg, "up");
		int is_up = u && !strcmp(u, "yes");

		for (struct vici_node *ike = msg->child; ike; ike = ike->next) {
			struct tunnel *t = ike->type == VN_SECTION ? by_conn(ts, ike->name) : NULL;
			const char *uid = t ? vn_get(ike, "uniqueid") : NULL;
			uint32_t id = uid ? (uint32_t)strtoul(uid, NULL, 10) : 0;

			if (!t)
				continue;
			if (is_up && !strcmp(name, "child-updown") && child_installed(ike))
				up(ts, t, ike);
			else if (!is_up && (t->state == T_CONNECTING || (t->state == T_UP && id == t->ike_uid)))
				down(ts, t, !strcmp(name, "ike-updown") ? "IKE_SA down" : "CHILD_SA down");
		}
	} else if (!strcmp(name, "ike-rekey")) {
		for (struct vici_node *ike = msg->child; ike; ike = ike->next) {
			struct tunnel *t = ike->type == VN_SECTION ? by_conn(ts, ike->name) : NULL;
			const char *o = t ? vn_get(vn_child(ike, "old"), "uniqueid") : NULL;
			const char *n = t ? vn_get(vn_child(ike, "new"), "uniqueid") : NULL;

			if (t && o && n && t->state == T_UP && strtoul(o, NULL, 10) == t->ike_uid) {
				t->ike_uid = (uint32_t)strtoul(n, NULL, 10);
				read_pcscf(ts, t);
				logmsg("[%s] IKE_SA rekeyed: %s -> %s", t->conf->name, o, n);
			}
		}
	}
	vici_node_free(msg);
}

static const char *state_name(enum tunnel_state s)
{
	switch (s) {
	case T_OFF: return "off";
	case T_WAIT: return "waiting";
	case T_CONNECTING: return "connecting";
	case T_UP: return "up";
	}
	return "?";
}

int tunnel_status(const struct tunnels *ts, int i, char *buf, size_t len)
{
	const struct tunnel *t = &ts->t[i];
	int n = snprintf(buf, len, "tunnel=%s conn=%s netns=%s if=%s", state_name(t->state),
		t->conn, t->ns, t->ifname);

	if (t->state == T_UP) {
		n += snprintf(buf + n, len > (size_t)n ? len - (size_t)n : 0, " ike=%u vip4=%s vip6=%s pcscf=",
			t->ike_uid, t->vip4[0] ? t->vip4 : "-", t->vip6[0] ? t->vip6 : "-");
		for (int k = 0; k < t->n_pcscf; k++)
			n += snprintf(buf + n, len > (size_t)n ? len - (size_t)n : 0, "%s%s", k ? "," : "", t->pcscf[k]);
		if (!t->n_pcscf)
			n += snprintf(buf + n, len > (size_t)n ? len - (size_t)n : 0, "-");
	} else if (t->err[0]) {
		n += snprintf(buf + n, len > (size_t)n ? len - (size_t)n : 0, " last=\"%s\"", t->err);
	}
	return n;
}

void tunnels_shutdown(struct tunnels *ts)
{
	for (int i = 0; i < ts->n; i++) {
		struct tunnel *t = &ts->t[i];
		const char *errmsg;
		struct vici_msg m;
		int idx;

		init_close(t);
		secagree_drop(ts, t);
		if (ts->cmd >= 0) {
			if (t->state == T_UP || t->state == T_CONNECTING)
				terminate(ts, t, 5000);
			vm_init(&m);
			vm_kv(&m, "name", t->conn);
			request(ts, "unload-conn", &m, &errmsg, NULL);
			vm_free(&m);
		}
		if (t->rt_ns >= 0) {
			idx = rtnl_link_index(t->rt_ns, t->ifname);
			if (idx > 0)
				rtnl_link_del(t->rt_ns, idx);
			close(t->rt_ns);
		}
		if (t->xf_ns >= 0)
			close(t->xf_ns);
		if (t->nsfd >= 0) {
			close(t->nsfd);
			netns_delete(ts->netns_dir, t->ns);
		}
		explicit_bzero(&ids[i], sizeof(ids[i]));
	}
	if (ts->cmd >= 0)
		close(ts->cmd);
	if (ts->ev >= 0)
		close(ts->ev);
	if (ts->rt_host >= 0)
		close(ts->rt_host);
	if (ts->xf_host >= 0)
		close(ts->xf_host);
}

/* --- sec-agree and sockets for Asterisk ------------------------------------ */

int tunnel_secagree_nl(struct tunnels *ts, int i, struct secagree_nl *nl)
{
	struct tunnel *t;

	if (i < 0 || i >= ts->n)
		return -EINVAL;
	t = &ts->t[i];
	if (t->state != T_UP || t->nsfd < 0)
		return -ENETDOWN;
	if (ts->xf_host < 0) {
		ts->xf_host = nl_open(NETLINK_XFRM);
		if (ts->xf_host < 0) {
			int rc = ts->xf_host;

			ts->xf_host = -1;
			return rc;
		}
	}
	if (t->xf_ns < 0) {
		t->xf_ns = netns_nl_open(t->nsfd, NETLINK_XFRM);
		if (t->xf_ns < 0) {
			int rc = t->xf_ns;

			t->xf_ns = -1;
			return rc;
		}
	}
	*nl = (struct secagree_nl){ .xf_ns = t->xf_ns, .xf_host = ts->xf_host, .if_id = t->if_id };
	return 0;
}

int tunnel_ue_addr(const struct tunnels *ts, int i, int family, union ims_addr *a)
{
	const struct tunnel *t;
	const char *s;

	if (i < 0 || i >= ts->n)
		return -EINVAL;
	t = &ts->t[i];
	s = family == AF_INET ? t->vip4 : t->vip6;
	if (t->state != T_UP || !s[0] || ims_addr_parse(s, a) != family)
		return -ENETDOWN;
	return 0;
}

int tunnel_socket(struct tunnels *ts, int i, int family, int type, uint16_t port, int any)
{
	union ims_addr a;
	struct sockaddr_storage ss = { 0 };
	socklen_t sl;
	int fd, one = 1, rc;

	if ((family != AF_INET && family != AF_INET6) ||
	    (type != SOCK_DGRAM && type != SOCK_STREAM) || !port)
		return -EINVAL;
	rc = tunnel_ue_addr(ts, i, family, &a);
	if (rc)
		return rc;
	fd = netns_socket(ts->t[i].nsfd, family, type | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return fd;
	if (family == AF_INET) {
		struct sockaddr_in *s4 = (struct sockaddr_in *)&ss;

		s4->sin_family = AF_INET;
		s4->sin_port = htons(port);
		if (!any)
			s4->sin_addr = a.v4;
		sl = sizeof(*s4);
	} else {
		struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&ss;

		s6->sin6_family = AF_INET6;
		s6->sin6_port = htons(port);
		if (!any)
			s6->sin6_addr = a.v6;
		sl = sizeof(*s6);
		setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
	}
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	if (bind(fd, (struct sockaddr *)&ss, sl) < 0) {
		rc = -errno;
		close(fd);
		return rc;
	}
	return fd;
}
