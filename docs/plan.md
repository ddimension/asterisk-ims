# asterisk-ims — plan

_Agreed with the user on 2026-12-19._

asterisk-ims makes the phone number of a SIM card an Asterisk line. An IMS UE
of our own registers the SIM's identity with the operator's IMS over
**VoWiFi** (ePDG, IKEv2 + EAP-AKA). Calls run as an ordinary PJSIP endpoint
in Asterisk. The protocol work is ported from
[wwand-ims](https://github.com/ddimension/wwand-ims), where the same UE runs
on OpenWrt in ucode and has been measured on hardware. The packages are built
for Debian trixie and published in the ddimension APT repository, next to the
Asterisk 22 packages of
[asterisk-debian](https://github.com/ddimension/asterisk-debian).

## 1. Decisions

| Topic | Decision |
|---|---|
| Topology | Asterisk runs on a Debian host. The SIM stays in a modem on an OpenWrt router that runs wwand, or later sits in a card reader on the Asterisk host |
| SIM sharing | not exclusive: the modem keeps its data connection; its own IMS is switched off (`wwandctl ims fix`), so only Asterisk registers the IMPI |
| Access | VoWiFi only. The IMS PDN ends in the modem on the router and is not reachable from the Debian host |
| Asterisk integration | a native C module, `res_pjsip_ims`: the line is a PJSIP endpoint (`Dial(PJSIP/<number>@ims-1)`, incoming calls go to a configured context) |
| Privileges | a root helper, `ims-netd` (systemd), owns everything that needs `CAP_NET_ADMIN`: charon over vici, the netns, the XFRM interface, the sec-agree SAs, the card. Asterisk keeps no extra privileges |
| Isolation | one network namespace per line. The XFRM interface is created in the host and moved into the line's netns. Only IKE and the outer ESP use the host network. No VRF, no policy routing, no firewall of our own |
| Sockets | `ims-netd` creates the sockets inside the netns and passes them to Asterisk (`SCM_RIGHTS`) |
| SIP UDP | `pjsip_udp_transport_attach2()` with the passed socket |
| SIP TCP | needed: the network sends large requests over TCP to `port_us` (wwand-ims measured the MT INVITE, 2454 bytes, and the reg-event NOTIFY, about 2.4 kB, over TCP; fragments do not pass). A socket-factory hook in pjsip's TCP transport, as a pjproject patch in asterisk-debian |
| RTP | an out-of-tree RTP engine `ims` that wraps `res_rtp_asterisk` and swaps its sockets for netns sockets (`dup2`) |
| Card | a generic card API in `ims-netd` with two kinds of backend: `wwand:` (a router over ubus/HTTPS, the restricted `wwand.simauth` object) and `rsim:<spec>` (wwand-rsim's `rsim-card` as a child process: PC/SC, Phoenix, Smartmouse, AT, Bluetooth SAP, remote SIM banks) |
| Codecs | passed through, no transcoding: AMR-WB and AMR are in our Asterisk, EVS is pass-through only (`res_format_attr_evs`) |
| Emergency calls | not supported; refused audibly, as in wwand-ims |
| Licence | GPL-2.0-only, like wwand-ims, so it can link with Asterisk (GPL-2.0) |

## 2. Components

```
 OpenWrt router (wwand)                     Debian host
 ┌─────────────────────────┐  ubus/HTTPS   ┌──────────────────────────────────────────┐
 │ modem + SIM             │◄─────────────►│ ims-netd (root, systemd)                  │
 │ wwand-simauth plugin    │  identity,    │  card API ── wwand: │ rsim: (rsim-card)   │
 │  (ubus wwand.simauth,   │  aka          │  vici ──► charon (IKE, EAP-AKA ext-aka)   │
 │   rpcd ACL)             │               │  netns ims<n>, XFRM if, addresses, routes │
 └─────────────────────────┘               │  sec-agree SAs (NETLINK_XFRM in the netns)│
                                           │  socket factory: fds over a Unix socket   │
   ePDG ◄─── IKEv2 / ESP over the host ───►│                                           │
                                           ├──────────────────────────────────────────┤
                                           │ Asterisk                                  │
                                           │  res_pjsip_ims: REGISTER (IMS-AKA,        │
                                           │   sec-agree), reg-event, IMS headers,     │
                                           │   the line's endpoint, its RTP sockets    │
                                           │   swapped into the netns                  │
                                           └──────────────────────────────────────────┘
```

| Component | Language | Origin |
|---|---|---|
| `ims-netd` | C | new; logic from wwand-ims `vowifi/ctl.uc`, `vowifi/tunnel.uc`, `vowifi/vici.uc`, `ue/secagree.uc`, `ue/kcrypto.uc`, `src/xfrm/` |
| card API, USIM layer | C, in `ims-netd` | ported from wwand-ims `ue/aka.uc`, `ue/reader.uc` |
| strongSwan plugins `ext-aka`, `epdg-idr` | C | wwand-ims `src/strongswan/`, built against Debian's strongSwan 6.0.x. The `ext-aka` program asks `ims-netd` for the AKA |
| `res_pjsip_ims` | C | new; logic from wwand-ims `ue/reg.uc`, `ue/regevent.uc`, `ue/call.uc`, `sipd/line_ue.uc`, `sipd/profile.uc` |
| profiles | config | the keys of wwand-ims `ims_profile`, the derivations of section 4 |

## 3. Network setup on the Debian host

Per line `n` (numbers derived from the line's position, as in wwand-ims
`sipd/lines.uc`; an option overrides each):

| Item | Default |
|---|---|
| netns | `ims<n>` under `/run/netns` (`ip netns exec ims<n> …` works for debugging) |
| XFRM interface | `ims<n>`, `if_id` 7001+n, MTU 1280 |
| charon connection | `asterisk-ims<n>` |
| SIP ports | `port_us`/`port_uc` from the profile, +n |
| RTP range | from `rtp.conf`; `ims-netd` binds the same port inside the netns |

Order of a bring-up:

1. Create the netns, bring `lo` up, set `ip_forward=0`, `accept_ra=0`.
2. Create the XFRM interface in the host netns with its `if_id`, then move it
   into the line's netns. The SA and policy lookup of the tunnel stays in the
   host netns (x-netns), the clear text side is in the line's netns.
3. Load and initiate the connection over vici: NAI `0<IMSI>@nai.epc.mnc…`,
   no IDr (epdg-idr), virtual IP request (IPv4 and IPv6), P-CSCF request,
   `if_id_in/out`. DPD and IKE retransmissions as in wwand-ims
   (`files/vowifi-strongswan-ike.conf`), so a dead tunnel is found within
   about 50 s. charon's dpd/close actions are `clear`/`none`: only
   `ims-netd` brings the tunnel back.
4. Inside the netns: the inner address on `ims<n>`, the default route over
   it (IPv4 and IPv6, whichever the ePDG gave).
5. The P-CSCF addresses come from charon's `ims-pcscf` plugin (RFC 7651
   attributes, `/run/strongswan-ims/pcscf/<conn>-<IKE_SA unique id>`),
   read when vici reports the IKE_SA up.
6. Tell Asterisk over the Unix socket: line up, inner address, P-CSCFs.
7. During registration `res_pjsip_ims` asks for the sec-agree SAs (the four
   SAs and policies of TS 33.203 7.1, transport mode, in the netns) and for
   the sockets on `port_us`/`port_uc`.

The host only needs to let IKE out (UDP 500/4500, ESP) and the answers back
in. Behind NAT charon uses NAT-T with keepalives.

## 4. Card API

```
identity()          -> { imsi, iccid, mnc_digits, imei? }
aka(rand, autn)     -> { res, ck, ik } | { auts }
(plain AKA only: EAP-AKA towards an untrusted ePDG, TS 33.402 8.2)
```

| Backend | How | Exclusive |
|---|---|---|
| `wwand:<url>#modem=<name>` | ubus over HTTPS to the router's `wwand.simauth` object (rpcd login user with an ACL for that object only, the certificate pinned by fingerprint). One call per AKA, the router opens and closes the channel | no: the modem keeps using the card |
| `rsim:<spec>` | `rsim-card <spec>` as a child process, its JSON line protocol (`power_up`, `tpdu`, `status`). Our USIM layer: SELECT ADF USIM, EF_ICCID, EF_IMSI, EF_AD, AUTHENTICATE, T=0 61xx/6Cxx | yes: the line owns the card |

`wwand.simauth` on the router (wwand core main 1d90cfc lets a plugin
publish its own ubus object; built by the wwand session, interface agreed
2026-12-19, first tests on the J3455/RM500Q). It is cut down to what pure
VoWiFi needs (checked against wwand-ims' VoWiFi on Telekom DE, 2026-11-21).

| Method | Returns | Errors |
|---|---|---|
| `list` | the modems the allowlist grants, with ICCID and backend | |
| `identity {modem}` | imsi, iccid, mnc_digits (EF_AD), imei (optional), generation | no_modem, no_card, card_lent, sim_transport, not_allowed |
| `aka {modem, rand, autn}` | res, ck, ik, or sync + auts (plain AKA only) | mac, no_modem, no_card, card_lent, sim_transport, not_allowed, busy and rate_limited (both with `retry_after_ms`) |

- AKAs on one card are queued (one runs, one waits); `busy` only when that
  queue is full or the modem holds the card for a moment (an eSIM
  operation, a slot switch, a card reset). An AKA takes well under a second.
  The rate limit is about 10 per minute per card.
- AKA' is not needed: an untrusted ePDG uses EAP-AKA (TS 33.402 8.2), and
  IMS-AKA in REGISTER is plain AKA too.
- Without an IMEI, `+sip.instance` is a UUID URN (TS 24.229 5.1.1.2.1
  allows it); with one, `urn:gsma:imei:…` (Telekom DE registered that way).
  IMPU from the IMSI; the network returns P-Associated-URI.

**Live:** `wwand.simauth` sends the ubus event `changed` { modem, what,
iccid, generation } on card events only:

| what | Meaning | ims-netd |
|---|---|---|
| `card` | ICCID/IMSI changed, or the card readable again | `identity` again; a new IMSI takes the line down and up (new tunnel, new registration) |
| `gone` | the modem or its card gone | the line down at once |
| `lent` | the card lent to another modem through rsim | the line down |

A network change of the modem does not matter: the ePDG follows from the
home PLMN in the IMSI. `ims-netd` subscribes over HTTPS
(`GET /ubus/subscribe/wwand.simauth`, `Authorization: Bearer <sid>`, an SSE
stream); every answer carries `generation`, so a poll is the fallback.
uhttpd checks the session only when the stream opens: `ims-netd` logs in
with a long `timeout` (rpcd has no upper limit; every access renews it) and
reopens the stream when it drops.

Router setup (goes into our docs):

```
# /etc/config/rpcd
config login
	option username 'asterisk'
	option password '$p$<system user>'      # or a crypt hash
	list read 'wwand-simauth'
	list write 'wwand-simauth'              # ACL group from /usr/share/rpcd/acl.d/wwand-simauth.json:
	                                        # wwand.simauth list/identity/aka + :subscribe
# /etc/config/network
config wwand_modem 'wwmodem1'
	list simauth_user 'asterisk'            # without it no login gets the modem
```

### What the line derives itself (no carrier config from the router)

| Item | From |
|---|---|
| ePDG | `epdg.epc.mnc<MNC>.mcc<MCC>.pub.3gppnetwork.org` from the IMSI and mnc_digits (TS 23.003 19.4.2.9) |
| EAP identity | `0<IMSI>@nai.epc.mnc<MNC>.mcc<MCC>.3gppnetwork.org` (TS 23.003 19.3.2) |
| IKE/ESP proposals | defaults: `aes256-sha512-modp4096` plus strongSwan's `default` (Telekom DE accepted that) |
| PANI | `IEEE-802.11` (wwand-ims option vowifi_pani) |
| SIP timers, sec-agree, transport | built-in defaults (wwand-ims' profile values) and what the network says (Security-Server, the registration's expiry) |

Everything can be adjusted locally. Precedence, lowest first:

1. the built-in defaults and what is derived from the IMSI;
2. the profile in the line's config (any key: ePDG, IKE/ESP proposals,
   PANI, sec-agree algorithms, timers, User-Agent);
3. per-SIM overrides, matched by ICCID/IMSI (like wwand-ims `ims_sim`).

A status command shows each effective value with the layer it comes from.

`ims-netd` is the card's only owner and queues requests: charon's `ext-aka`
(EAP-AKA in IKE) and `res_pjsip_ims` (IMS-AKA in REGISTER) both go through it.

## 5. Phases

| Phase | Content | Done when |
|---|---|---|
| 0 spike (**done** 2026-12-19, docs/spike.md) | x-netns XFRM interface on the trixie kernel; card access to the Chateau's GDSP SIM over ubus/HTTPS; strongSwan with ext-aka/epdg-idr against Debian's strongSwan; a tunnel to the ePDG in a line netns; P-CSCF and inner address; a REGISTER from inside the netns up to the 401 | the 401 with Security-Server arrives in the netns |
| 1 (**done** 2026-12-19) | `ims-netd` (card, tunnel, netns, sec-agree, fd passing: **done** with phase 0), `res_pjsip_ims` REGISTER with IMS-AKA and sec-agree, reg-event, status on the CLI and over AMI. A refresh needs a second set of client ports (TS 33.203 7.4: port_us, port_ps stay, port_uc and port_pc are new; ims-netd answers `ERR conflict` otherwise): res_pjsip_ims alternates port_uc between two values (5062/5066) with port_us 5064 fixed. Asterisk reaches the socket through `[general] group = asterisk` (all but `aka`) | registered, refreshed, re-registered after a tunnel loss |
| 2 (**done** 2026-12-19, docs/spike.md "Phase 1 and 2") | calls MO/MT: 100rel/PRACK, DTMF (RFC 4733), the RTP sockets in the line's netns (no engine of its own: res_pjsip_ims swaps them when the first SDP goes out, section 0.10's dup2), the pjproject TCP hook (asterisk-debian 9998). Preconditions and hold: not needed by Vodafone DE so far | calls both ways with AMR-WB |
| 3 (**done** 2026-12-19; two lines live on the 3CX host 2026-12-19 to 2026-12-20, calls between them) | robustness (restarts of Asterisk, charon, ims-netd; re-auth: reg event `shortened`; network de-registration; P-CSCF failover, Retry-After), the carrier options in layers (section 4, `ims show config`, `ims-netctl config`), `rsim:` backend (tested against a stand-in rsim-card), CLIR, preconditions for MT (RFC 3312), b=AS/ptime/maxptime | |
| 4 (**done** 2026-12-19, 0.4.0 on 2026-12-20) | Debian packages, CI (with the RTP swap guard, `.github/ci/rtp-guard.sh`), APT repository; then video (IR.94), SMS over IP (sending on, receiving off by default), ims-netd as its own user | in ddimension/debian_repository, live on the 3CX host |

## 6. Work outside this repository

Assigned to the wwand session on 2026-12-19; the user settles the details
there.

| Where | What |
|---|---|
| wwand | `wwand-simauth`, a plugin of its own (AT, MBIM, QMI over core `sim.uc`'s APDU path): `list`, `identity`, `aka` and the `changed` event of section 4, no raw APDUs, no keys in the log. In progress; on the Chateau (wwand pre14) only after an upgrade, which the user decides |
| wwand core | plugins may register their own ubus object: done (main 1d90cfc) |
| wwand-rsim | `rsim-card` as a Debian package: **done** (0.1.1+p28-0~av1, amd64/trixie, in ddimension.github.io/debian_repository, all reader backends; new releases imported every 6 h; pcscd recommended) |
| asterisk-debian | the pjproject socket-factory hook for TCP (patch 9998, under `third-party/pjproject/patches/`); pjproject headers in `asterisk-dev-pjproject` (pkg-config `asterisk-pjproject`), so that an out-of-tree module can use pjsip: **done** in av2 |

## 7. Packages (phase 4)

| Package | Contents | Depends |
|---|---|---|
| `asterisk-ims` | `res_pjsip_ims.so`, sample configs | `asterisk (= <exact version>)`: rebuilt for every Asterisk release |
| `ims-netd` | the helper and `ims-netctl`, `ims-netd.service`, a sample `/etc/ims-netd/ims-netd.conf`, `docs/admin.md`; `ims-netd -t` checks a setup | `charon-systemd`, `libcharon-extra-plugins` (eap-aka), `strongswan-ims-plugins` |
| `strongswan-ims-plugins` | `ext-aka`, `epdg-idr` (wwand-ims), `ims-pcscf` (ours: the P-CSCF request and a state file per IKE_SA for ims-netd; no log parsing, in place of strongSwan's `p-cscf`, which Debian does not build), the drop-in configs | pinned to Debian's strongSwan version; built against its source with Debian's flags (docs/spike.md 0.3, 0.4); depends on `libcharon-extra-plugins` (eap-aka) and `libstrongswan-extra-plugins` (fips-prf: EAP-AKA's PRF, without it charon answers EAP-AKA with NAK) |
| `rsim-card` | from wwand-rsim (recommended, for `rsim:`) | in the repository since 0.1.1+p28-0~av1 |

CI and releases follow asterisk-debian: build in `debian:trixie`, a GitHub
release `debian/<version>` with a `…__trixie.tar` asset, picked up by
debian_repository.

## 8. Test setup

- The Debian host for builds and netns tests: this machine (trixie, kernel
  7.0.14-pve, `esp4`, `esp6`, `xfrm_user`, `xfrm_interface` available);
  builds only under /vol/release/asterisk-ims.
- No raw `wwand modem_apdu` access (decided 2026-12-19): the cards are
  reached through `wwand-simauth` only, rpcd logins `asterisk` with the
  ACL `wwand-simauth`, passwords in sesa (CLAUDE.md), certificates pinned.
- Live: the 3CX host (production). line1 = the
  Telekom DE SIM of the NR7101 (192.168.5.202, wwmodem0), for good
  (wwand-ims-sipd there disabled). Vodafone DE on the Chateau's RG650E
  (wwmodem0, eUICC profile) was line0 from 2026-12-19 to 2026-12-20; the
  Chateau is the internet fallback again (slot 1, Telekom), line0 is out
  (its config kept in /root/ims-line0-off-20261220 on the host), the
  Chateau's `simauth_user asterisk` and rpcd login stay for later tests,
  only with the user's go.
- Without a second line there is no call between own lines: an incoming
  test call from outside rings the real 3CX phones.
- The GDSP SIM (901/28) of the first spike has no public ePDG (its 3GPP
  name resolves to 127.0.0.1).
- The `rsim:` backend is tested against a stand-in rsim-card
  (`ims-netd/tests/fake_rsim_card.py`), not yet with a real reader.

## 9. Open questions

- Answered: the GDSP operator has no public ePDG; Vodafone DE's is
  `epdg.epc.mnc002.mcc262.pub.3gppnetwork.org`, MODP_2048, IPv6 only
  inside (docs/spike.md 0.7).
- Answered: the network takes the VoWiFi registration while the modem's
  data PDN is up on the same SIM (0.7, the modem's own IMS off).
- Answered for Asterisk 22.12: where RTP's sockets are opened, and how the
  wrapper swaps them (0.10). Guarded in every CI build since 2026-12-20:
  `.github/ci/rtp-guard.sh` loads `test_ims_rtpguard.so` into the
  repository's Asterisk; it swaps an RTP instance's sockets for ones in a
  netns of its own and sends and receives through them, and checks in a
  call to itself that the RTP instances exist when the SDP goes out.
- The pjproject TCP hook: its shape is settled and tested (0.9,
  `patches/pjproject/`); submitted upstream as pjsip/pjproject#5588
  (2026-12-20, CLA signed); reviewed 2026-12-21, the two optional
  points worked in (8328ec8), merged 2026-12-22 (432b82ce); 9998 stays
  until Asterisk bundles a pjproject release with it.
- An RTP socket callback in Asterisk, to replace the swap: submitted as
  asterisk/asterisk#2426 (2026-12-21, `patches/asterisk/upstream/`),
  closed the same day by a maintainer ("not accept this change at this
  point", labelled ai-generated). The swap and its CI guard stay.
