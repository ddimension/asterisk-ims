/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 André Valentin <avalentin@marcant.net> */
/*
 * NETLINK_XFRM: SAs and policies (ported from wwand io/src/wwand-xfrm.c, the
 * binding wwand-ims' sec-agree uses). fd is a NETLINK_XFRM socket opened in
 * the netns the SA or policy belongs to. Returns 0 or -errno.
 *
 * Which netns gets what for a line (docs/spike.md 0.1): the sec-agree SAs and
 * the outbound policies in the line's netns, the inbound SAs with the XFRM
 * interface's if_id; the inbound policies in the host netns with that if_id
 * (and the same selectors in the line's netns against plain text).
 */
#ifndef IMS_XFRM_H
#define IMS_XFRM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "rtnl.h"

struct xfrm_sel_spec {
	int family;
	union ims_addr src, dst;
	int src_len, dst_len;     /* prefix lengths; 0 with a zero address = any */
	uint8_t proto;            /* 0 = any */
	uint16_t sport, dport;    /* 0 = any */
	int ifindex;              /* 0 = any */
};

struct xfrm_algo_spec {
	const char *name;         /* kernel name: "hmac(sha1)", "cbc(aes)" */
	const uint8_t *key;
	size_t key_len;           /* bytes */
	unsigned int trunc_bits;  /* auth only; 0 = 96 */
};

struct xfrm_sa_spec {
	int family;
	union ims_addr src, dst;
	uint32_t spi, reqid, if_id;
	bool tunnel;              /* false = transport (sec-agree) */
	struct xfrm_algo_spec auth;
	struct xfrm_algo_spec enc;   /* name NULL = ecb(cipher_null) */
	bool has_sel;
	struct xfrm_sel_spec sel;
	uint8_t replay_window;
	bool update;              /* UPDSA: keys for a SPI reserved by alloc_spi */
};

enum xfrm_dir_spec { XDIR_IN, XDIR_OUT, XDIR_FWD };

struct xfrm_policy_spec {
	enum xfrm_dir_spec dir;
	struct xfrm_sel_spec sel;
	uint32_t priority, if_id;
	/* the one template: ESP, mode, its endpoints (tunnel) and reqid */
	bool tunnel;
	union ims_addr tmpl_src, tmpl_dst;
	uint32_t reqid;
	bool optional;            /* "level use" */
	bool update;
};

/* reserve a SPI for an inbound SA (a larval SA): *spi on success */
int xfrm_alloc_spi(int fd, int family, const union ims_addr *src, const union ims_addr *dst,
                   uint32_t min, uint32_t max, bool tunnel, uint32_t *spi);

int xfrm_sa_add(int fd, const struct xfrm_sa_spec *sa);
int xfrm_sa_del(int fd, int family, const union ims_addr *src, const union ims_addr *dst,
                uint32_t spi);

int xfrm_policy_add(int fd, const struct xfrm_policy_spec *p);
int xfrm_policy_del(int fd, enum xfrm_dir_spec dir, const struct xfrm_sel_spec *sel,
                    uint32_t if_id);

/* empty a netns' SA and policy tables (a line's netns, which holds only ours) */
int xfrm_flush(int fd);
/* delete the transport-mode policies with this if_id and priority (the host's
 * sec-agree inbound policies of one line, left over by a crash); returns how
 * many, or -errno. After an error the socket may still hold the rest of
 * the dump: close it. */
int xfrm_policy_flush_ours(int fd, uint32_t if_id, uint32_t priority);

#endif
