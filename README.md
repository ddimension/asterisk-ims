# asterisk-ims

The number of a mobile SIM as a line in Asterisk, over VoWiFi. No phone
and no SIP trunk are involved. The Asterisk host acts as the IMS UE
(the phone side): it builds the IPsec tunnel to the operator's ePDG and
registers with the IMS through it, the way a phone does Wi-Fi calling.
The operator must offer VoWiFi (a publicly resolvable ePDG).

```
  SIM in a router (OpenWrt + wwand)            Asterisk host (Debian trixie)
 ┌──────────────────────────────┐   HTTPS    ┌──────────────────────────────────┐
 │ modem ── wwand-simauth       │◄──────────►│ ims-netd ── charon (strongSwan)  │
 │ AKA + identity only,         │  ubus/rpcd │   │  a netns per line,           │
 │ one rpcd login, one ACL      │            │   │  sec-agree, P-CSCF           │
 └──────────────────────────────┘            │   ▼  sockets (SCM_RIGHTS)        │
                                             │ Asterisk + res_pjsip_ims         │
                                             └───────────────┬──────────────────┘
                                                IKEv2/ESP    │  UDP 500/4500, ESP
                                                             ▼
                                               operator ePDG ── IMS (P-CSCF)
```

The SIM stays where it is. The router keeps its data connection; the
Asterisk host only borrows the SIM's authentication (EAP-AKA for the
tunnel, IMS AKA for SIP). The modem's own IMS must be off, or two UEs
register with the same identity (`wwandctl ims <modem> fix`; data is not
affected). A card reader on the Asterisk host via `rsim-card` (PC/SC,
Phoenix, ...) is implemented, but tested only against a stand-in so far,
not a real reader.

## What works

- Incoming and outgoing calls (AMR-WB and AMR, with `codec_amr` from the
  repository's Asterisk), IMS sec-agree (IPsec to the P-CSCF),
  preconditions on incoming calls, the reg event, P-CSCF failover,
  re-registration after a tunnel loss.
- Several lines, each with its own tunnel, network namespace and ports.
  SIP and RTP never touch the host's own network; of the IMS traffic only
  IKE and ESP leave the host. Besides that the host talks HTTPS to the
  router (the SIM's AKA) and resolves the ePDG.
- SMS over IP (TS 24.341): sending is on by default, receiving is off
  (the modem keeps getting SMS). With receiving off, a sent SMS counts
  as delivered once the network accepts it (202).
- Video calls (GSMA IR.94, H.264 passed through, not transcoded; `h264`
  in `allow =` on both sides). A network that refuses video offers is
  remembered per number and then per SIM.
- CLIR, AMI action `IMSShowLines`, `ims show lines` / `ims show config`.
- Tested live in 2026-12:

  | Operator | Calls | SMS | Video |
  |---|---|---|---|
  | Telekom DE | in and out | sent (the test SIM had no SMS service) | refused by the network (488); off by default |
  | Vodafone DE | in and out | both ways | yes |

  Each operator differs. Operator settings come as per-SIM layers and
  can be overridden locally.

Not supported: emergency calls (no emergency registration) and VoLTE
(the radio side belongs to the modem).

## Install

Debian trixie (amd64) packages from the
[ddimension APT repository](https://ddimension.github.io/debian_repository);
add it as its [README](https://github.com/ddimension/debian_repository#use-the-repository)
says, then:

```sh
apt install ims-netd strongswan-ims-plugins asterisk-ims
```

- `asterisk-ims` needs the Asterisk 22 of the same repository at exactly
  the version it was built for; it replaces Debian's Asterisk
  ([asterisk-debian](https://github.com/ddimension/asterisk-debian)). That
  Asterisk carries a small pjproject patch for TCP sockets in another
  network namespace, an earlier form of what pjproject merged as
  pjsip/pjproject#5588; it goes once Asterisk bundles that pjproject.
- charon's settings for this are global (no virtual IP and no routes in
  the host), and installing `strongswan-ims-plugins` restarts charon:
  other IPsec connections on the host are affected, see
  [docs/admin.md](docs/admin.md).
- On the router: OpenWrt with [wwand](https://github.com/ddimension/wwand)
  1.10 or later, `wwand-simauth`, and uhttpd with HTTPS and
  `uhttpd-mod-ubus`.

Setting up a line takes about ten minutes:
**[docs/admin.md](docs/admin.md)**.

## Layout

| Path | What |
|---|---|
| `ims-netd/` | the helper: SIM access (wwand, rsim), ePDG tunnel via vici, netns, sec-agree SAs, sockets for Asterisk |
| `strongswan/` | charon plugins: `ext-aka` (AKA from ims-netd), `epdg-idr`, `ims-pcscf` |
| `asterisk/` | `res_pjsip_ims`: registration, calls, SMS, video, CLI/AMI |
| `debian/` | packaging; CI builds, tests and releases on GitHub Actions |
| `docs/` | [admin.md](docs/admin.md) (setup), [plan.md](docs/plan.md) (design), [spike.md](docs/spike.md) (measurements) |

## Notes

- Your operator's terms may restrict using the SIM outside a phone.
  Check them before you use this in production.
- This project was written with the help of an AI coding assistant
  (Claude). The design, the tests on real networks and the maintenance
  are done by a person, who answers issues.

## License

GPL-2.0-only (`strongswan/`: GPL-2.0-or-later), see
[debian/copyright](debian/copyright).
