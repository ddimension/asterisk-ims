/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 André Valentin <avalentin@marcant.net> */
/*
 * IMS security agreement on the UE side (3GPP TS 33.203 7.1, Annex H and I):
 * the four transport-mode ESP SAs and their policies between the UE's
 * protected ports (port_uc, port_us) and the P-CSCF's (port_pc, port_ps),
 * the keys from the USIM's CK/IK. Ported from wwand-ims ue/secagree.uc.
 *
 * Where each piece goes (docs/spike.md 0.1): every SA in the line's netns,
 * the inbound ones with the XFRM interface's if_id; the outbound policies in
 * the line's netns; the inbound policies in ims-netd's own netns with the
 * if_id (that is where the kernel checks a packet that came through the
 * tunnel), and the same selectors in the line's netns as well, so plain
 * text on those ports is dropped there too.
 *
 * The selectors carry no protocol: one set protects the port pair's UDP and
 * TCP alike (TS 33.203 7.1).
 */
#ifndef IMS_SECAGREE_H
#define IMS_SECAGREE_H

#include <stddef.h>
#include <stdint.h>

#include "rtnl.h"

#define SECAGREE_SLOTS 2        /* the registration and its refresh */
#define SECAGREE_PRIORITY 1000  /* of every policy of ours (a crash's leftovers
                                 * are found by it, xfrm_policy_flush_ours) */

enum secagree_state { SA_NONE, SA_RESERVED, SA_ACTIVE };

struct secagree_set {
	enum secagree_state state;
	int family;
	union ims_addr ue, pc;
	uint16_t port_uc, port_us, port_pc, port_ps;
	uint32_t spi_uc, spi_us;    /* inbound, ours (Security-Client) */
	uint32_t spi_pc, spi_ps;    /* outbound, the P-CSCF's (Security-Server) */
	uint32_t reqid;             /* the first of four */
	uint32_t if_id;
	/* what this set put into the kernel, so that a rollback or a clear
	 * takes away its own pieces only, never another slot's: bit i = row
	 * i's SA (the inbound larval SAs are ours from the reservation on);
	 * policies: bit i = row i in the line's netns, bit 4+i = row i's
	 * inbound one in the host */
	uint8_t sa_mask, pol_mask;
};

/* the netlink sockets a set is applied with */
struct secagree_nl {
	int xf_ns;                  /* NETLINK_XFRM in the line's netns */
	int xf_host;                /* NETLINK_XFRM in ims-netd's netns */
	uint32_t if_id;             /* the line's XFRM interface */
};

/* is alg / ealg one we support (TS 33.203 names)? */
int secagree_alg_ok(const char *alg);
int secagree_ealg_ok(const char *ealg);

/*
 * Reserve the two inbound SPIs (larval SAs P-CSCF -> UE) before the first
 * REGISTER: the ones announced in Security-Client. The set must be SA_NONE;
 * it keeps the addresses and ports. 0 or -errno.
 */
int secagree_reserve(const struct secagree_nl *nl, struct secagree_set *s, int family,
                     const union ims_addr *ue, const union ims_addr *pc,
                     uint16_t port_uc, uint16_t port_us, uint32_t reqid);

/*
 * Fill a reserved set in from the chosen Security-Server entry and the
 * USIM's keys: four SAs, then their policies. All or nothing: on an error
 * the set is taken down again (reservation included). *step names what
 * failed. 0 or -errno.
 */
int secagree_apply(const struct secagree_nl *nl, struct secagree_set *s,
                   const char *alg, const char *ealg,
                   uint32_t spi_pc, uint32_t spi_ps, uint16_t port_pc, uint16_t port_ps,
                   const uint8_t ck[16], const uint8_t ik[16], const char **step);

/*
 * Would set n, filled in so far (reserved: the P-CSCF's ports 0), clash with
 * set o of the other slot? The kernel keys policies by selector and SAs by
 * SPI: two sets must not share a row. A refresh keeps the server ports
 * (port_us, port_ps) and takes new client ports (TS 33.203 7.4): so n's
 * port_uc must be new, and n's (port_us, port_pc) pair too.
 */
int secagree_conflict(const struct secagree_set *n, const struct secagree_set *o);

/* take a set down: policies first (no packet goes out in clear between the
 * steps), then the SAs; missing pieces are no error */
void secagree_clear(const struct secagree_nl *nl, struct secagree_set *s);

#endif
