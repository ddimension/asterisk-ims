/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 André Valentin <avalentin@marcant.net> */
/*
 * A line's VoWiFi tunnel, driven over vici: ims-netd loads the connection
 * (load-conn, built from the card's identity and the line's settings),
 * initiates it, and follows it by charon's events (ike-updown,
 * child-updown, ike-rekey); it brings it back with a growing pause.
 *
 * The network: one netns per line (NETNS_DIR/ims-<line>) and an XFRM
 * interface ims<index> with if_id 7001+index, created in ims-netd's netns
 * and moved into the line's (docs/spike.md 0.1: the ESP packets stay in
 * the host, the inner traffic is the line's). When the tunnel is up the
 * inner addresses and default routes go into the line's netns.
 *
 * Connection names: asterisk-ims<index> (charon's epdg-idr names its
 * connections one by one: strongswan/conf/epdg-idr.conf lists 0..15;
 * ims-pcscf picks them by the prefix).
 */
#ifndef IMS_TUNNEL_H
#define IMS_TUNNEL_H

#include <poll.h>
#include <stdint.h>
#include <time.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "card.h"
#include "conf.h"
#include "secagree.h"
#include "vici.h"

#define TUNNEL_IF_ID_BASE 7001
#define TUNNEL_MAX_PCSCF 8

enum tunnel_state {
	T_OFF,          /* no identity yet */
	T_WAIT,         /* waiting for the next attempt */
	T_CONNECTING,   /* initiated, waiting for child-updown */
	T_UP,
};

struct tunnel {
	int index;
	const struct line_conf *conf;
	char conn[32];
	char ns[80];
	char ifname[16];
	uint32_t if_id;
	int nsfd;                   /* the line's netns, -1 before */
	int rt_ns;                  /* NETLINK_ROUTE inside it */
	int xf_ns;                  /* NETLINK_XFRM inside it, -1 before */
	int net_ok;

	enum tunnel_state state;
	time_t next;                /* T_WAIT: when to try; T_CONNECTING: give up */
	time_t since;
	unsigned backoff;
	uint32_t ike_uid;
	int init_fd;                /* vici connection of a running initiate */
	char vip4[INET_ADDRSTRLEN];
	char vip6[INET6_ADDRSTRLEN];
	char pcscf[TUNNEL_MAX_PCSCF][INET6_ADDRSTRLEN];
	int n_pcscf;
	char epdg[256];
	char err[160];
	struct secagree_set sa[SECAGREE_SLOTS];
};

struct tunnels {
	struct tunnel t[CONF_MAX_LINES];
	int n;
	const char *vici_path;
	const char *pcscf_dir;
	const char *netns_dir;
	int cmd;                    /* vici command connection, -1 = none */
	int ev;                     /* vici event connection */
	time_t vici_retry;
	int rt_host;                /* NETLINK_ROUTE in ims-netd's netns */
	int xf_host;                /* NETLINK_XFRM in ims-netd's netns, -1 before */
	const struct conf *conf;    /* the SIM sections (conf_tunnel_effective) */
};

void tunnels_init(struct tunnels *ts, const struct conf *c);
/* create the netns and interfaces; 0 or -errno (logged) */
int tunnels_net_setup(struct tunnels *ts);

/* the card's identity of line i is known (again): a tunnel may start */
void tunnel_identity(struct tunnels *ts, int i, const struct card_identity *id);
/* the identity is gone (no card, a swap): the tunnel goes down */
void tunnel_drop(struct tunnels *ts, int i, const char *why);

/* timers and the vici connections; returns ms until the next deadline */
int tunnels_tick(struct tunnels *ts, time_t now);
/*
 * The fds to poll: the event connection and every initiate still running
 * (charon 6.0.1 has no state events: a failed attempt shows only in the
 * answer to initiate, so each attempt has a connection of its own).
 * Returns how many were filled in.
 */
int tunnels_poll_fds(const struct tunnels *ts, struct pollfd *p, int max);
/* handle what poll found on those fds */
void tunnels_on_poll(struct tunnels *ts, const struct pollfd *p, int n);

/*
 * The netlink sockets sec-agree needs for tunnel i (opened on first use).
 * 0, or -errno; -ENETDOWN when the tunnel is not up.
 */
int tunnel_secagree_nl(struct tunnels *ts, int i, struct secagree_nl *nl);

/* the UE's inner address of that family; -ENETDOWN when there is none */
int tunnel_ue_addr(const struct tunnels *ts, int i, int family, union ims_addr *a);

/*
 * A socket of tunnel i's netns (SOCK_DGRAM or SOCK_STREAM), bound to the
 * inner address of that family (any: the wildcard, which keeps serving
 * the netns across tunnels and inner addresses) and the port,
 * SO_REUSEADDR, close-on-exec: what Asterisk's SIP transports get over
 * SCM_RIGHTS. fd or -errno.
 */
int tunnel_socket(struct tunnels *ts, int i, int family, int type, uint16_t port, int any);

/* the line's ePDG: its epdg setting, else the 3GPP FQDN (TS 23.003 19.4.2.9) */
void tunnel_epdg_name(const struct conf *c, const struct line_conf *lc, const struct card_identity *id,
                      char *out, size_t len);
/* does it resolve to something other than loopback? 0, or -1 with err */
int tunnel_epdg_check(const char *epdg, char *err, size_t len);

/* one status line of tunnel i into buf */
int tunnel_status(const struct tunnels *ts, int i, char *buf, size_t len);

/* bring every tunnel down (terminate, unload) and remove the interfaces */
void tunnels_shutdown(struct tunnels *ts);

#endif
