# Spike results

## 0.1 XFRM interface across netns (2026-12-19, kernel 7.0.14-pve)

First measured with a throw-away iproute2 script, now covered by
`ims-netd/tests/nstest_xnetns.c` (0.2), which uses only our netlink code.
Namespaces: H (host: veth to the ePDG, tunnel SAs with `if_id 7001`), P (the
ePDG), C (the P-CSCF behind it), I (the line: `ims1`, created in H with
`if_id 7001`, moved to I).

| Check | Result |
|---|---|
| ping I → C through `ims1`; no SA exists in I | works: the tunnel's SA/policy lookup and the outer ESP stay in H |
| a UDP socket made in I (setns in a child), passed over `SCM_RIGHTS` to a process that never leaves H | works: the socket keeps I's netns, its traffic goes over `ims1` |
| sec-agree transport ESP inside the tunnel, SAs and policies in I only | **fails**: the answer is decrypted in I, then dropped, `XfrmInTmplMismatch` counted in **H** |
| the same with the inbound policy in H (`if_id 7001`), the inbound SA in I without an if_id | fails the same way |
| the inbound policy in H (`if_id 7001`) and the inbound SA in I carrying `if_id 7001` | works |

What the measurements show (the kernel's inbound check for a packet that
came in over an XFRM interface goes through `xfrmi_decode_session`, which
gives the interface's own netns and `if_id`):

- the sec-agree **inbound policy must be in H with the `if_id`**. In I alone
  it is never asked for these packets;
- the **inbound SA in I must carry the `if_id`** too (without it the check in
  H fails the same way, `XfrmInTmplMismatch`);
- that policy in H is also the guard against plain text: a datagram to the
  protected port that comes through the tunnel without the transport ESP is
  dropped by it; with it removed, the plain text gets through (`nstest_xnetns`
  3b, 3c). An inbound policy in I adds nothing for traffic over the tunnel.

So the sec-agree set is split across the two netns:

| Item | Netns | `if_id` |
|---|---|---|
| outbound SAs (UE → P-CSCF) | line (I) | none (the outbound lookup in I runs without one) |
| outbound policies | line (I) | none |
| inbound SAs (P-CSCF → UE) | line (I): the SPI lookup on input uses the device's netns | the interface's (7001) |
| inbound policies | host (H) | the interface's (7001) |

wwand-ims puts an `if_id` on its sec-agree SAs and policies for VoWiFi as
well (`ue/secagree.uc` `opts.if_id`); in one netns that is the same rule.

## 0.2 The same in C, over netlink only (2026-12-19)

`ims-netd/src/` (nl, netns, rtnl, xfrm; the XFRM part ported from wwand
`io/src/wwand-xfrm.c`) builds the whole scene of 0.1 without iproute2:
named netns (bind mounts), veth, the XFRM interface made in H and moved to
I, addresses, routes, sysctl inside a netns, SAs (transport and tunnel) and
policies, a socket opened inside I (`netns_socket`) and used from H.
`nstest_xnetns` (ctest, under `unshare -rnm`): all checks pass.

Still to check: IPv6 (inner and outer), TCP over the sec-agree ports. Done in 0.8.

## 0.3 The charon plugins on Debian's strongSwan (2026-12-19)

Built in the image `.github/ci/Dockerfile` (debian:trixie plus
`build-dep strongswan`), against `apt-get source strongswan`
(6.0.1-6+deb13u9), configured with Debian's own flags
(`debian/rules override_dh_auto_configure`); libsimaka from that tree for
the link, `/usr/lib/ipsec` as RUNPATH (where Debian has it).

| Plugin | Source | Result |
|---|---|---|
| `ext-aka` | wwand-ims `src/strongswan/ext_aka` | builds without a warning, loads |
| `epdg-idr` | wwand-ims `src/strongswan/epdg_idr` | builds without a warning, loads |
| `p-cscf` | strongSwan's own (RFC 7651), **not built by Debian** | builds from the same tree and loads; not used: `ims-pcscf` (0.4) instead |

Load test: Debian's `charon-systemd` + `libcharon-extra-plugins` in a
container with `CAP_NET_ADMIN` only (its own netns): `loaded plugins:
charon-systemd epdg-idr ext-aka p-cscf … eap-aka …`.

Findings:
- wwand-ims' plugins are written for strongSwan 6.0.7 (OpenWrt), whose
  `PLUGIN_DEFINE` 6.0.1 lacks; `strongswan/sw_compat.h` (force-included)
  maps it to `<name>_plugin_create()`, the wwand-ims sources stay as they
  are.
- strongswan.conf: one setting per line. `epdg-idr { load = yes
  connections = x }` on one line is not loaded (the value runs to the end
  of the line).
- `make` of the configured tree needs `ACLOCAL=: AUTOMAKE=: AUTOCONF=:
  AUTOHEADER=:`: Debian's patches leave the autotools timestamps stale.

Not yet: the `ext-aka` program side (charon runs
`/usr/libexec/strongswan/ext-aka aka <identity> <RAND> <AUTN>`; for us it
asks `ims-netd`), a real tunnel.

## 0.4 ims-pcscf: the P-CSCF addresses for ims-netd (2026-12-19)

strongSwan's `p-cscf` only logs the addresses (`received P-CSCF server IP
…`), and wwand-ims parses them out of that log line; Debian does not build
it anyway. The user wants no log parsing (2026-12-19), so
`strongswan/ims_pcscf` is a plugin of ours: it requests the RFC 7651
attributes for every connection whose name starts with `asterisk-ims` (per
inner family with a virtual IP, the request logic of p-cscf) and writes them
to `/run/strongswan-ims/pcscf/<conn>-<IKE_SA unique id>`, atomically, one
address per line. The file goes when the IKE_SA releases its attributes; a
starting charon clears the directory. ims-netd reads the file of the IKE_SA
vici reports up (the attributes are handled before that), also after a
restart of its own. A reauthentication gives a new IKE_SA and so a new
file: ims-netd follows the unique id. An IKE rekey moves the attributes to
the new IKE_SA without handling them again (ike_sa.c `inherit_post`); an
`ike_rekey` listener moves the entry and renames the file to the new id. On
load only files of ours (`<prefix>…-<digits>`) are cleared. No list of connection names to keep
in step (p-cscf needs `enable.<conn>` for each).

Test `strongswan/tests/pcscf-docker-test.sh`: a stand-in ePDG (Debian's
charon, PSK, pools with attributes 20/21) and the client with the plugin,
two containers with `CAP_NET_ADMIN` in their own netns, Debian's
strongswan.conf untouched (drop-ins only). Passes:

- the plugin loads, the tunnel comes up;
- `asterisk-ims0-<uniqueid from vici list-sas>` holds 198.51.100.1,
  198.51.100.2 and 2001:db8::1;
- a second connection `other0` to the same ePDG gets no request and no file;
- after `swanctl --rekey --ike` the file carries the new IKE_SA's id,
  the old one is gone;
- after both IKE_SAs are terminated the directory is empty.

Pitfalls met: strongSwan's `METHOD()` casts the interface pointer to the
private struct, so every interface must be the first member of a struct of
its own (the handler as a second member crashed charon); CMake folds
repeated `-include` options (`SHELL:` keeps them); replacing Debian's
strongswan.conf drops `load_modular` and charon-systemd aborts.

## 0.5 The card path: ims-netd, ims-netctl, wwand.simauth (2026-12-19)

- `ims-netd/src/card.{h,c}`: the generic card API (identity, plain AKA)
  with backends chosen by the URI; `card_wwand.c` speaks to a router's
  `wwand.simauth` over ubus/HTTPS (libcurl, json-c). The certificate is
  pinned by its SHA-256 fingerprint in an OpenSSL verify callback, in place
  of a CA and a host name; plain http is refused. An expired session
  (-32002) means one re-login and a repeat.
- `ims-netd` (for now only the cards): INI config (`conf.c`, a section per
  line, the password from `password_credential` = systemd LoadCredential or
  a 0600 `password_file`, never in the config), a SOCK_SEQPACKET control
  socket for its own uid (`ctl.h`). The log has no keys, RES, AUTS or IMSI.
- `ims-netctl aka <identity> <RAND> <AUTN>` is ext-aka's program interface
  as it is (`strongswan/conf/ext-aka.conf`: `program = /usr/sbin/ims-netctl`);
  ims-netd finds the line by the IMSI in charon's NAI.
- Test `ims-netd/tests/card-wwand-test.sh` (ctest `card_wwand`) against
  `fake_rpcd.py`: identity after a session expiry, RES/CK/IK for a NAI,
  AUTS, mac, busy with retry_after_ms, an unknown IMSI, a malformed RAND,
  not_allowed, a wrong certificate refused, no secrets in the log, a
  world-readable password file refused. Passes.
- Against the Chateau (E392, wwmodem1, login `asterisk`): `identity` ok,
  mnc_digits 2. No AKA yet: a real one needs the ePDG's challenge.

### Review 2026-12-19 (everything so far), fixed

| # | Finding | Fix |
|---|---|---|
| 1 | ims-pcscf: an IKE rekey left the file under the old id | `ike_rekey` listener; test with `swanctl --rekey` |
| 2 | the TLS pin needed the system CA store; a libcurl without OpenSSL would have ignored the callback | VERIFYPEER off (the callback switches to SSL_VERIFY_PEER with the pin), OpenSSL flavour checked at open, every setopt checked, a new connection must have passed the pin, no TLS session cache; tested with an empty /etc/ssl/certs |
| 3 | a swapped SIM stayed cached | a miss reads every line again; a changed `generation` in the aka answer or `mac` marks the line for a new read; test |
| 4 | an AKA could outlast ims-netctl's 30 s | router timeouts 3 s connect / 10 s total |
| 5 | ims-pcscf cleared every file in state_dir | only its own file names |
| 6 | secrets in libcurl/OpenSSL/json-c buffers | `PR_SET_DUMPABLE` 0; documented as best effort |
| 7 | router strings unchecked | detail printable ASCII only; IMSI/ICCID/IMEI digit checks before copying; retry_after_ms clamped; status types checked |
| 8 | `<IMSI>@realm` lost a digit | a realm needs the leading identity type `0`; test |
| 9 | a second ims-netd took the socket; no receive timeout | connect first and refuse; directory owner/mode checked; 2 s timeouts per client |
| 10 | nl_talk: signed length, truncation, seq | `n > 0`, MSG_TRUNC → -EMSGSIZE, atomic seq |
| 11 | netns_create left the placeholder when waitpid failed | unlinked |

## 0.6 ims-netd drives the tunnel over vici (2026-12-19)

The user's requirement: charon is set up dynamically over the vici socket,
and ims-netd monitors it, without swanctl files.

- `ims-netd/src/vici.{h,c}`: a vici client of our own (Debian ships no
  libvici headers): builder, parser into a tree, request/answer, events.
- `ims-netd/src/tunnel.{h,c}`: per line a netns `ims-<line>`, an XFRM
  interface `ims<i>` (if_id 7001+i) made in ims-netd's netns and moved into
  the line's; `load-conn` anew before each attempt (epdg-idr), `initiate` on
  a vici connection of its own, polled: charon 6.0.1 has no state events,
  so a failed attempt shows only in initiate's answer. `ike-updown`,
  `child-updown` and `ike-rekey` on the event connection follow the tunnel;
  up: the inner addresses and default routes into the line's netns, the
  P-CSCFs from ims-pcscf's file; down: a pause of 10 s doubling to 300 s.
  After a restart of ims-netd, `list-sas` adopts an established tunnel. A
  lost vici connection takes the lines down and reconnects every 5 s.
- Connection names `asterisk-ims<i>`: epdg-idr names connections one by
  one (`strongswan/conf/epdg-idr.conf` lists 0..15).
- Dry run (`spike/epdg-live.sh`, `DRY=1`: ePDG 192.0.2.1, nobody answers),
  privileged container: netns and interface made, load-conn and initiate
  accepted, the failed attempt seen at once ("establishing CHILD_SA 'ims'
  failed"), retried after 10 s; after ims-netd stops no IKE_SA and no netns.
- Live run with the GDSP SIM (901/28, the Chateau's E392): **the network
  has no public ePDG**. `epdg.epc.mnc028.mcc901.pub.3gppnetwork.org`
  resolves to 127.0.0.1 (default resolver, 1.1.1.1, 8.8.8.8), charon sent
  IKE_SA_INIT to itself and refused itself with AUTH_FAILED. No request
  reached the network, the card was not asked. wwand-ims ran this SIM over
  VoLTE only; its VoWiFi was measured with Telekom DE.
  ims-netd now refuses an ePDG that resolves only to loopback, with that
  message and the longest pause.

## 0.7 Live: tunnel and IMS registration with Vodafone DE (2026-12-19)

The card: the Chateau's RG650E (`wwmodem0`, the internet fallback; the
user allowed it to be down for a few hours), slot 2, the eUICC's Vodafone
DE profile (262/02), the modem's own IMS off. `simauth_user asterisk` on
wwmodem0 (see the wwand note below). `spike/epdg-live.sh` with
`MODEM=wwmodem0 SIPD=keep REGISTER=1` (sipd's line uses the other SIM).

- **charon needs `fips-prf`** for EAP-AKA (its PRF); Debian ships it in
  `libstrongswan-extra-plugins`. Without it charon answers the ePDG's
  EAP-AKA request with "EAP method not supported" and an EAP-NAK, and the
  card is never asked. In the image, in `docs/plan.md` section 7 and in
  `ims-netd -t`.
- **Tunnel**: the ePDG wants MODP_2048 (INVALID_KE for modp4096, charon
  retries by itself); proposal AES_CBC_256/HMAC_SHA2_512/PRF_HMAC_SHA2_512.
  The ePDG answers with its own IDr (epdg-idr accepts it), EAP-AKA through
  ims-netd and wwand.simauth succeeds, the CP reply carries one IPv6
  address and two IPv6 P-CSCFs (no IPv4), ims-pcscf hands them over. One
  ePDG address (…168) refused the first IKE_AUTH with AUTH_FAILED in every
  run (before any EAP), the other (…169) took it; ims-netd's retries (10,
  20 s) bring the tunnel up in about 30-70 s.
- **Registration** (`spike/ims-register.py`, the client res_pjsip_ims
  will be; everything privileged done by ims-netd): sockets on 5062/5064
  made in the line's netns and passed over SCM_RIGHTS; `sa-reserve`; the
  unprotected REGISTER (1761 bytes, fragmented on the 1400 MTU of `ims0`)
  -> 401 AKAv1-MD5 with one Security-Server entry (hmac-sha-1-96,
  aes-cbc, port-s 6000); `imsaka` -> RES (CK/IK stay in ims-netd);
  `sa-apply`; the protected REGISTER -> **200 OK** (IMPUs sip: and tel:,
  a Path, no Service-Route, expires 6392); the answer came on 5064 from
  the P-CSCF's port-c (as wwand-ims found: Vodafone answers to the Via
  port). **de-REGISTER over TCP** 5062 -> 6000 inside the SAs -> 200 OK.
  `sa-clear` left no SA in the line's netns and no sec-agree policy in the
  host; after ims-netd stopped no IKE_SA and no netns.
- wwand (1.10.0_pre65): `sim_slot` and `simauth_user` set in one commit
  lost the plugin option (the modem restarted through wwand's retire path
  after the options were handed out). Two reloads touching only
  `simauth_user` fixed it; the wwand session has the fix (with the user).

## 0.8 sec-agree in ims-netd, and over IPv6 (2026-12-19)

`ims-netd/src/secagree.{h,c}` (from wwand-ims `ue/secagree.uc`): reserve
the two inbound SPIs, the four SAs and their policies with the keys of TS
33.203 Annex I, all or nothing, and the way down (policies first). Split
across the netns as 0.1 found. The control socket gained `imsaka`,
`sa-reserve`, `sa-apply`, `sa-clear` and `socket` (ims-netd/src/ctl.h);
CK/IK never leave ims-netd (wiped after `sa-apply` or 30 s). A tunnel
that goes down or comes back with a new IKE_SA takes its sets with it.

`nstest_secagree6` (ctest, `unshare -rnm`): IPv6 inside and outside,
secagree.c on the UE side, the P-CSCF's side by hand: UDP uc -> ps and
back, UDP pc -> us and back, TCP uc -> ps, TCP pc -> us (the INVITE that
Vodafone sends over TCP), plain text dropped, nothing left after
`secagree_clear`, and a failing apply rolled back completely. All pass.
That closes 0.2's "still to check".

## 0.9 pjproject: a socket factory for the TCP transport (2026-12-19)

pjproject 2.17 (Asterisk 22.12's) creates the TCP listener's socket
(`sip_transport_tcp.c:1672`) and each outgoing connection's
(`:1008`) itself and binds an outgoing one to port 0; sec-agree needs the
protected client port, and the socket must come from the line's netns.
`patches/pjproject/0100-pjsip-tcp-socket-factory.patch`: an optional
`sock_create()` in `pjsip_tcp_transport_cfg`, used for both, the socket
bound already (pjsip skips its bind and SO_REUSEADDR). Without the
callback nothing changes. `patches/pjproject/test-tcp-socket-factory.sh`
applies it to 2.17, builds pjlib/pjlib-util/pjsip and checks: the
listener's socket from the callback on the fixed port us, a connection to
it accepted, an outgoing connection's socket from the callback, coming
from the fixed port uc. All pass. For asterisk-debian it goes under
`third-party/pjproject/patches/` (as 9997 does).

UDP needs no patch: `pjsip_udp_transport_attach2()` takes a socket that
exists already.

## 0.10 RTP: when Asterisk opens its sockets (Asterisk 22.12)

- chan_pjsip makes the RTP instance in `res_pjsip_sdp_rtp.c:285`
  (`ast_rtp_instance_new(endpoint->media.rtp.engine, …)`), when a session's
  media is set up: before our offer (outgoing call) and when an offer
  arrives (incoming), so before any SDP is written.
- `res_rtp_asterisk.c:4150` `rtp_allocate_transport()` creates the socket
  and binds it at once to a random port of the range; RTCP (when not
  muxed) gets its own socket later, in the RTCP property
  (`res_rtp_asterisk.c:9138`).
- The engine is chosen per endpoint (`rtp_engine =` in pjsip.conf). So
  `res_rtp_ims` registers an engine "ims" whose callbacks are the
  "asterisk" engine's (taken with `ast_rtp_instance_get_engine()` from an
  instance of it), except `new` and the RTCP property: they call the
  original and then `dup2()` a socket that ims-netd made in the line's
  netns, bound to the inner address and the same port, over the one
  Asterisk bound (to the wildcard address in the host, since the inner
  address does not exist there). The fd number stays, nothing else in
  Asterisk sees a difference. ICE and DTLS stay off for IMS endpoints.
  Getting the socket is one request to ims-netd's control socket, well
  under a millisecond, synchronous at that point.

## Phase 0: done

All of section 5's phase 0 is shown on the live network: the XFRM
interface across netns, the card over wwand.simauth, charon with our
plugins on Debian's strongSwan, the tunnel to the ePDG in the line's
netns, P-CSCF and inner address, and beyond the 401 a full registration
with sec-agree and a de-registration over TCP.

## Phase 1 and 2: done (2026-12-19)

`res_pjsip_ims` on Asterisk 22.12 (asterisk-debian av2 with patch 9998),
in the live container `spike/ast-live.sh` against Vodafone DE through the
Chateau's SIM:

- REGISTER: unprotected 401, IMS-AKA through ims-netd, the four
  sec-agree SAs, the protected REGISTER 200 with P-Associated-URI and
  Service-Route; the reg event subscribed. Refreshed in time (asked
  `expires = 600`, granted 473 s, refreshed after half; the network did
  not challenge again). After the tunnel was cut (`swanctl --terminate`):
  registered again within 8 s, with a new inner address and P-CSCF. A
  module reload de-registers (200) and registers again at once.
- MO call to the mailbox: INVITE to `tel:` with phone-context, reliable
  183 with SDP, PRACK, 180, 200, ACK, BYE; AMR, RTP both ways, no loss.
- MT call from a fixed line (easybell): INVITE over TCP to port_us, 100
  and 200 back over TCP, the copies of the responses over UDP uc→ps (what
  Vodafone DE acts on), ACK, Echo for 20 s with AMR-WB both ways
  (575/656 packets, loss 0), BYE from the far end.
- RTP: no engine of its own. Asterisk binds its RTP and RTCP sockets in
  the host; `res_pjsip_ims` swaps them (dup2, section 0.10) for sockets
  ims-netd makes in the line's netns on the same port, when the first SDP
  of the session goes out, and writes the inner address into the SDP and
  as the instance's local address. Asterisk's own poll loop sees the same
  fd numbers.
- Asterisk logs `acl.c: Cannot connect to <media peer>: Network is
  unreachable` once per call: `ast_ouraddrfor()` in the host's netns.
  Harmless; the local address is set right after.
- Paging OPTIONS (found 2026-12-19, fixed in 0.3.2): before an MT call
  Vodafone DE sends OPTIONS over UDP from port_pc to port_us, with a Via
  that names port_ps and has no `rport`. RFC 3261 18.2.2 answers to the
  Via port, port_us→port_ps has no SA, the 200 left in plain text and the
  P-CSCF retransmitted the OPTIONS up to ten times (the INVITE came over
  TCP anyway). TS 33.203 7.1 wants the response on the SA the request
  came in on, to its source: `res_pjsip_ims` sets `rport` on every UDP
  request of a line before pjsip's transaction layer, so stateless
  responses and transactions answer to port_pc. Live after the fix: one
  OPTIONS, one 200, no retransmission.
- TCP listener teardown (crash 2026-12-20, fixed in 0.4.0): a connection
  pjsip's TCP listener accepted keeps `tp->factory`, and Asterisk's message
  filter reads the listener's address from it for every message it sends.
  The line destroyed its listener while the P-CSCF's connection stayed
  open; the next request on it (after a module unload) made pjsip answer
  501 through the freed listener: `pj_strdup` of a garbage length, pool
  exception without a handler, `__longjmp_chk` SIGSEGV. Now the module
  tracks the accepted connections (transport state callback), shuts
  them down first and destroys the listener once they are gone. The
  listener is bound to the wildcard of the netns and kept across
  tunnels (an accepted connection is named by its own address, no
  addr_name); a new netns (ims-netd restarted) gets a new one, the old
  one goes with its connections; an unload that cannot close them is
  refused. Verified: unload with a connection open, ims-netd restarted
  with one open; Asterisk ran on, calls both ways after.
- Video (0.4.0): Vodafone DE takes our offer `m=video RTP/AVPF` with
  H.264 and rtcp-fb; towards Telekom DE the video comes back refused
  (port 0). Telekom DE answers every INVITE with a video m-line, port 0
  included, with 488, with or without AVPF, fmtp or a lower b=AS; a
  voice INVITE with `;video` in the Contact goes through.
- SMS over IP (0.4.0, 2026-12-20): Vodafone DE answers our MESSAGE with
  RP-DATA 202, then sends the SC's RP-ACK in a MESSAGE to our contact,
  and delivers SMS to us over IMS once the contact has `+g.3gpp.smsip`
  (our RP-ACK report: 202). Tested: to our own number, 1 part GSM 7-bit
  with umlauts and €, 7 parts UCS-2 with an emoji, joined. Telekom DE
  answers 202 too, but sends the report only to a contact with
  `+g.3gpp.smsip`; with it, the NR7101's SIM gets RP-ERROR cause 10
  (call barred): no SMS on that SIM. So without `sms_receive` a sent SMS
  is known as taken by the network, no more.
- ims-netd as its own user (0.4.0): charon drops CAP_CHOWN after loading
  its plugins, so ims-pcscf cannot fchown its files: the state directory
  is setgid ims-netd (chowned while charon still may), its files inherit
  the group.
