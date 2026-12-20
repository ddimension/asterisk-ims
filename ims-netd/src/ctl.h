/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 André Valentin <avalentin@marcant.net> */
/*
 * ims-netd's control socket: SOCK_SEQPACKET, one request and one answer
 * per connection, text. Who may connect is the socket's mode: 0600 for
 * root, 0660 with [general] group (Asterisk's). Root may send everything,
 * the group everything but aka, which hands out CK/IK (SO_PEERCRED).
 *
 *   aka <identity> <RAND hex> <AUTN hex>
 *       identity: charon's EAP identity "0<IMSI>@nai.epc..." or a bare IMSI;
 *       the line whose card has that IMSI answers.
 *       -> "RES <hex>\nCK <hex>\nIK <hex>\n"   (ext-aka's program output)
 *       -> "AUTS <hex>\n"                       (sequence out of sync)
 *   identity <line>
 *       -> "OK imsi=<> iccid=<> mnc_digits=<> imei=<> generation=<>\n"
 *   status
 *       -> "OK\n" then one line per line:
 *          "<line> card=<ok|error name> [detail=\"...\"] [tunnel=<state> ...]"
 *          (the tunnel's fields: tunnel.c tunnel_status)
 *
 * For the SIP side (res_pjsip_ims; TS 33.203, RFC 3310, RFC 3329):
 *   imsaka <line> <RAND hex> <AUTN hex>
 *       -> "RES <hex>\n" (CK/IK stay in ims-netd for sa-apply, 30 s)
 *       -> "AUTS <hex>\n"
 *   sa-reserve <line> <slot 0|1> <P-CSCF addr> <port_uc> <port_us>
 *       -> "OK spi_uc=<n> spi_us=<n>\n"      (for Security-Client)
 *          | "ERR xfrm\n" (the kernel's reason in the journal)
 *   sa-apply <line> <slot> <alg> <ealg> <spi_pc> <spi_ps> <port_pc> <port_ps>
 *       the chosen Security-Server entry; keys of the last imsaka
 *       -> "OK\n" | "ERR no_keys\n" (no imsaka in the last 30 s)
 *          | "ERR not_reserved\n" | "ERR xfrm\n" (the kernel's reason in
 *          the journal)
 *   sa-clear <line> <slot>   -> "OK\n"
 *   socket <line> <udp|tcp> <4|6> <port> [any]
 *       -> "OK\n" with the socket attached (SCM_RIGHTS): made in the
 *          line's netns, bound to its inner address (any: the
 *          wildcard, still needing the tunnel up) and the port
 *       | "ERR addr_in_use\n" | "ERR socket\n"
 *   sa-*, socket without the line's tunnel up (or with tunnel = no)
 *       -> "ERR tunnel_down\n"; imsaka needs no tunnel
 *   sa-reserve, sa-apply whose rows the other slot holds -> "ERR conflict\n":
 *       a refresh takes new client ports (TS 33.203 7.4)
 *
 *   error -> "ERR <name> [retry_after_ms]\n": one word, the card's errors
 *       are card_strerror names; also no_such_line, invalid (the request
 *       itself),
 *       unknown_request, not_allowed (aka for the group)
 */
#ifndef IMS_CTL_H
#define IMS_CTL_H

#define CTL_SOCKET_DIR "/run/ims-netd"        /* the unit's RuntimeDirectory */
#define CTL_SOCKET_DEFAULT CTL_SOCKET_DIR "/ctl"
#define CTL_MSG_MAX 16384

#endif
