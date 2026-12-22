# Pull request draft for pjsip/pjproject

Patch: `0001-pjsip-socket-factory-callback-for-the-TCP-transport.patch`,
against pjproject master 2e7dc16 (2026-12-20). In asterisk-debian the same
change is `debian/patches/9998-pjsip-tcp-socket-factory.patch` (on the
pjproject 2.17 that Asterisk 22.12 bundles), in an earlier form: its
callback has no `local_addr` argument. Once upstream has it and Asterisk
bundles that version, 9998 goes and res_pjsip_ims' `tcp_sock_create`
takes the upstream signature.

Submitted 2026-12-20 as https://github.com/pjsip/pjproject/pull/5588
(branch `tcp-sock-create` of ddimension/pjproject); the CLA is signed
(license/cla green).

Review 2026-12-21 (nanangizz): it builds and the test covers the hunks,
and the lock question is settled (the callback stays under the transport
manager's lock). Two optional points: document socket ownership and that
QoS/sockopts apply after bind, and the restart and failure paths were not
tested. Both are in `0002-…` (8328ec8, the suggested test unchanged;
`transport_tcp_test` passes), and the PR has a reply. Merged 2026-12-22 by nanangizz as
432b82ce (squashed, same content as 8328ec8). It ships with the next
pjproject release; until Asterisk bundles that, 9998 stays.

Checked (2026-12-20, Debian trixie, gcc 14): `make` without warnings in the
changed files; `pjsip-test transport_tcp_test` passes with the new
`sock_create_test` (the whole TCP test, 169 s).

---

**Title:** pjsip: socket factory callback for the TCP transport

### Description

Adds an optional callback to `pjsip_tcp_transport_cfg`:

```c
pj_status_t (*sock_create)(void *user_data, int af,
                           const pj_sockaddr *local_addr,
                           const pj_sockaddr *rem_addr,
                           pj_sock_t *sock);
void *sock_create_user_data;
```

When set, the TCP transport calls it instead of `pj_sock_socket()` for the
listener (`rem_addr` NULL) and for every outgoing connection (`rem_addr` the
destination). `local_addr` is the address pjsip would bind to: the
listener's bind address (also the new one after
`pjsip_tcp_transport_restart()`), or for an outgoing connection the
listener's address with port 0. The socket returned is bound already: pjsip skips its own
`bind()` and `SO_REUSEADDR` and reads the local address back with
`getsockname()`, as before. QoS and `sockopt_params` are still applied.
On failure `*sock` is ignored. For outgoing connections the callback runs
with the transport manager's lock held (documented: it must not block for
long nor call transport functions). With the callback unset (the default
from `pjsip_tcp_transport_cfg_default()`), nothing changes.

### Motivation and Context

Some applications need sockets that pjsip cannot create itself:

- IMS (3GPP TS 33.203 7.1, sec-agree): the UE's protected ports are fixed.
  Outgoing TCP connections have to come from the protected client port,
  and the listener has to sit on the protected server port, in step with
  the IPsec SAs.
- Sockets of another network namespace: in our case (an IMS client for
  Asterisk over VoWiFi), every socket of a line lives in that line's
  network namespace. A privileged helper creates them and passes them in
  over a Unix socket; the application itself cannot enter the namespace.

The UDP transport already allows this with `pjsip_udp_transport_attach2()`.
TCP has no equivalent: `pjsip_tcp_transport_start*()`,
`pjsip_tcp_transport_lis_start()` and `pjsip_tcp_transport_restart()` all
create and bind their sockets themselves, and every outgoing connection is
bound to port 0. A callback, rather than an "attach" of one socket, also
covers outgoing connections and a listener that is created again by
`lis_start`/`restart`.

Open for review: whether you prefer the callback called outside the
transport manager's lock for outgoing connections; that would mean
restructuring `lis_create_transport()`, so the patch documents the lock
instead.

### How Has This Been Tested?

- New `sock_create_test` in `pjsip/src/test/transport_tcp_test.c` (run by
  `transport_tcp_test`): starts a listener with the callback, checks that
  its socket came from the callback (with the user data and the bind
  address as `local_addr`), then acquires an
  outgoing transport to a local peer and checks that its socket came from
  the callback and that the peer sees the connection from the port the
  callback bound.
- `pjsip-test transport_tcp_test` passes on Linux (Debian trixie, gcc 14).
- In production since 2026-12-19 in Asterisk 22.12 (bundled pjproject
  2.17) for an IMS client: the TCP listener in a network namespace,
  incoming INVITEs over TCP from the operator's P-CSCF.

### Types of changes

- [ ] Bug fix
- [x] New feature (non-breaking change which adds functionality)
- [ ] Breaking change

### Checklist

- [x] Followed the PJSIP coding style (C89, 4 spaces, Doxygen for the new
  fields)
- [x] The new configuration option is documented (Doxygen in
  `sip_transport_tcp.h`)
- [x] Added a test
