# Setting up a line

A line is a SIM whose number becomes a line in Asterisk, over VoWiFi: the
Asterisk host builds an IPsec tunnel to the operator's ePDG and registers
with the IMS through it. The SIM stays in a router running wwand; the
Asterisk host only borrows its authentication (AKA), the router keeps its
data connection.

What runs where:

| Where | What |
|---|---|
| the router (OpenWrt, wwand) | `wwand-simauth`: AKA and identity of a modem's SIM for one rpcd login, over HTTPS |
| the Asterisk host (Debian trixie) | `ims-netd` (the helper: card, tunnel, netns, sec-agree), charon with `strongswan-ims-plugins`, Asterisk with `asterisk-ims` |

The steps below need about ten minutes per line.

Without a router: the SIM may also sit in a card reader of the Asterisk
host (PC/SC, Phoenix, ...), see "A card reader on the host" below. Then
section 1 is not needed and the line owns the card.

## 1. On the router

1. wwand 1.10 or later with `wwand-simauth`, and uhttpd with HTTPS and
   `uhttpd-mod-ubus` (LuCI's usual setup):

       apk add wwand-simauth        # opkg install on older images

   Without a certificate (`/etc/uhttpd.crt` missing: uhttpd then does not
   listen on 443) install `px5g-mbedtls` and restart uhttpd, which makes
   one. Note its end date: the fingerprint of a new one must go into
   `tls_sha256`.

2. An rpcd login that may only use `wwand.simauth`. The ACL group
   `wwand-simauth` comes with the package. The password is stored as a
   SHA-512 crypt hash, never in clear text:

       pw_hash=$(openssl passwd -6)          # type the password twice
       # without openssl:
       #   read -rs password; pw_hash=$(uhttpd -m "$password"); unset password
       uci set rpcd.asterisk=login
       uci set rpcd.asterisk.username=asterisk
       uci set rpcd.asterisk.password="$pw_hash"
       uci add_list rpcd.asterisk.read=wwand-simauth
       uci add_list rpcd.asterisk.write=wwand-simauth
       uci commit rpcd && /etc/init.d/rpcd reload

3. Allow the login to use the modem's SIM (`wwmodem0` here):

       uci add_list network.wwmodem0.simauth_user=asterisk
       uci commit network && ubus call wwand reload

   Change `sim_slot` and `simauth_user` in separate commits, each followed
   by a reload: in wwand 1.10.0_pre65 a modem that restarts because of a
   new slot loses its plugin options (fixed in wwand after that).

4. The modem's own IMS must be off, or two UEs register with the same
   identity: `wwandctl ims wwmodem0 check` shows it, `wwandctl ims
   wwmodem0 fix` switches it off. Data is not affected.

5. Note the router's certificate fingerprint (on the router):

       openssl x509 -noout -fingerprint -sha256 -in "$(uci get uhttpd.main.cert)"

   (`-inform der` if the file is DER.) It goes into `tls_sha256`: the
   connection to the router carries the rpcd password and the SIM's
   answers (RES, CK, IK), outside the IPsec tunnel, which is built from
   them. Without `tls_sha256` the certificate is checked the usual way,
   against the host's CA store and the host name of the `card =` URL: a
   certificate from a CA the host trusts, with that name (or IP) in its
   SAN. uhttpd's self-signed certificate fails that check; it needs the
   pin. Unchecked is not possible.

## 2. On the Asterisk host

1. The packages from the ddimension repository
   (<https://ddimension.github.io/debian_repository>):

       apt install ims-netd strongswan-ims-plugins asterisk-ims

   `asterisk-ims` (the module `res_pjsip_ims`) needs the Asterisk of the
   same repository, at exactly the version it was built for (asterisk-debian
   with the pjproject patch 9998); apt pulls that in.

   `ims-netd` pulls in `charon-systemd`, `libcharon-extra-plugins`
   (eap-aka) and `libstrongswan-extra-plugins` (fips-prf, needed by
   EAP-AKA). The charon settings come as
   `/etc/strongswan.d/asterisk-ims.conf`: charon installs no virtual IP
   and no routes in the host (ims-netd puts them into the line's netns).
   Both are global charon settings: on a host whose other IPsec
   connections need a virtual IP from charon, give those a charon of
   their own.

   Installing or upgrading `strongswan-ims-plugins` restarts a running
   charon (it loads plugins only at start): every IPsec SA of the host
   goes down for a moment, other VPNs included.

   AppArmor: the package adds `include if exists
   <abstractions/strongswan-ims>` to
   `/etc/apparmor.d/local/usr.sbin.charon-systemd`, the rules its plugins
   need in charon's profile (Debian ships that profile in complain mode;
   with `aa-enforce` they keep working). They cover the default
   `state_dir` of ims-pcscf and `program` of ext-aka; other paths need
   rules of your own in that file.

2. The host must reach the router on TCP 443 (open a firewall between
   them for exactly this port) and the ePDG on UDP 500 and 4500. The
   router's fingerprint, seen from here, must match step 1.5:

       openssl s_client -connect 192.0.2.1:443 </dev/null 2>/dev/null |
         openssl x509 -noout -fingerprint -sha256

3. The password, readable by ims-netd's own user only (the package
   makes the system user `ims-netd`; the service runs as it, with only
   the capabilities CAP_NET_ADMIN, CAP_SYS_ADMIN and CAP_CHOWN):

       install -d -o ims-netd -g ims-netd -m 700 /etc/ims-netd/credentials
       (umask 077; cat > /etc/ims-netd/credentials/line0)   # type it, then Ctrl-D
       chown ims-netd:ims-netd /etc/ims-netd/credentials/line0

   ims-netd refuses a password file others may read or another user
   owns (root's files of 0.3.x became ims-netd's at the upgrade to
   0.4.0). As an alternative,
   a systemd credential: `LoadCredential=` in a drop-in for
   `ims-netd.service` and `password_credential =` in the line.

4. `/etc/ims-netd/ims-netd.conf`, one section per line (the package puts
   its commented example there when the file is missing; the example
   stays in `/usr/share/ims-netd/ims-netd.conf`, and upgrades leave the
   file alone):

       [line0]
       card = wwand:https://192.0.2.1/ubus#modem=wwmodem0
       tls_sha256 = AA:BB:...:FF   ; leave out for a CA-signed certificate
       username = asterisk
       password_file = /etc/ims-netd/credentials/line0

   Everything else is derived from the SIM: the NAI, the ePDG
   (`epdg.epc.mnc<MNC>.mcc<MCC>.pub.3gppnetwork.org`), the IMS domain.
   `epdg =` overrides the ePDG, for an operator whose 3GPP name does not
   resolve publicly; `apn`, `ike_proposals`, `esp_proposals` and `dpd`
   are the other tunnel keys.

   Per SIM, a section with `type = sim` (its first key) matched by a
   prefix of the IMSI or ICCID sets the same keys for the cards it
   matches, whichever line they are in:

       [vodafone-de]
       type = sim
       imsi = 26202
       dpd = 30

   The default, then the line's section, then each matching SIM section
   in file order; `ims-netctl config line0` shows each value in effect
   with its layer.

   And in `[general]`, for `asterisk-ims`:

       [general]
       group = asterisk

   so that Asterisk may use the control socket (`/run/ims-netd/ctl`
   becomes 0660 for the group). `aka`, which hands out CK and IK, stays
   with ims-netd itself and root (charon's ext-aka).

   What ims-netd needs from the host as its own user, set up by the
   package: `/run/netns` writable through an ACL
   (`/usr/lib/tmpfiles.d/ims-netd.conf`), charon's vici socket
   `/run/charon.vici` in the group `ims-netd` (set at each start of
   `strongswan.service` by a drop-in, and by `ims-netd.service`), and the
   P-CSCF files of the ims-pcscf plugin in that group too. A card reader
   on the host (rsim-card) needs the device's group: a drop-in with
   `SupplementaryGroups=dialout` for `ims-netd.service`.

5. Check the setup:

       ims-netd -t

   It reads the configuration, asks charon over vici for the plugins,
   reads each line's SIM through the router and resolves its ePDG:

       ok    configuration                /etc/ims-netd/ims-netd.conf: 1 line(s)
       ok    charon plugin                eap-aka
       ok    charon plugin                fips-prf
       ok    charon plugin                ext-aka
       ok    charon plugin                epdg-idr
       ok    charon plugin                ims-pcscf
       ok    charon plugin                vici
       ok    [line0] card                 SIM of 262/02 (MNC 2 digits)
       ok    [line0] ePDG                 epdg.epc.mnc002.mcc262.pub.3gppnetwork.org resolves
       everything in order

   What a `FAIL` means:

   | Message | Fix |
   |---|---|
   | `not_allowed` | the login is not in the modem's `simauth_user` list (router step 3) |
   | `transport ... does not match tls_sha256` | wrong fingerprint, or another certificate on the router |
   | `transport ... certificate is not trusted` | no `tls_sha256`, and the router's certificate is self-signed, from a CA the host does not trust, or not made out to the URL's host name |
   | `transport ... no CA store on this host` | no `tls_sha256`, and `ca-certificates` is not installed |
   | `auth` | wrong username or password |
   | `no_card`, `no_modem` | the modem has no SIM in its active slot, or is down |
   | `resolves only to loopback` | the operator has no public ePDG under its 3GPP name: VoWiFi needs `epdg =`, if the operator has one at all |
   | `charon plugin ... missing` | the package named in the message; restart charon (`systemctl restart strongswan`) |

6. Start it:

       systemctl enable --now ims-netd
       ims-netctl status

   `status` shows each line's card, tunnel, inner address and P-CSCFs:

       line0 card=ok tunnel=up conn=asterisk-ims0 netns=ims-line0 if=ims0 ike=1 vip4=- vip6=2001:db8::10 pcscf=2001:db8:1::5,2001:db8:2::5

   The tunnel comes up within about a minute (an ePDG may refuse the first
   attempts; ims-netd retries after 10 s, then 20 s, doubling up to 5
   minutes). `journalctl -u ims-netd` has the details, without keys or the
   IMSI.

## 3. In Asterisk

1. `/etc/asterisk/res_pjsip_ims.conf`, one section per ims-netd line:

       cp /usr/share/asterisk-ims/res_pjsip_ims.conf.sample /etc/asterisk/res_pjsip_ims.conf

   The sample's `[line0]` works as it is: everything is derived from the
   SIM and from what the network answers. Its comments name the options
   (the endpoint's name, EXTEN of incoming calls, the country code for
   national numbers, the ports, the sec-agree algorithms, the SIP timers,
   the reg event, preconditions).

   The carrier options also come per SIM: a section with `type = sim`
   and `imsi =` or `iccid =` (a prefix) sets them for the cards it
   matches, over the line's own. `ims show config` shows each value in
   effect and its layer:

       line0 (endpoint ims-line0, ports uc 5062/5066 us 5064)
         pani           IEEE-802.11                      default
         expires        600                              [line0]
         sec_ealgs      null                             [telekom-de] (SIM imsi 26201)
         country_code   49                               from the IMSI's MCC
         ...

2. The line's PJSIP endpoint:

       cp /usr/share/asterisk-ims/pjsip_ims.conf.sample /etc/asterisk/pjsip_ims.conf
       echo '#include pjsip_ims.conf' >> /etc/asterisk/pjsip.conf

   Set `context =` to where incoming calls go, and `allow =` to the codecs
   your other side speaks (AMR-WB and AMR need `codec_amr`, part of the
   asterisk package of the repository). No transport: the module gives the
   endpoint the line's own.

3. The dialplan:

       ; incoming: EXTEN is the line's number (+49...), CALLERID the caller's
       [from-ims]
       exten => _+X.,1,Dial(PJSIP/phone)

       ; outgoing: national (0...), international (00..., +...) alike
       exten => _0X.,1,Dial(PJSIP/${EXTEN}@ims-line0,120)

   Incoming calls and the number's other devices: the network may ring
   the number on more devices than this line, the phone with the SIM or
   a MultiSIM. An error answer from Asterisk to an incoming call then
   ends the call on all of them; say, a softphone app on that phone
   reports busy because the phone rings, and Asterisk passes the busy
   on. With `keep_ringing = yes` the line does not send such an answer:
   any 4xx to 6xx to the incoming INVITE after the line's first 1xx and
   before the call is answered (a NOTICE in the log says so). Asterisk's
   own leg ends at once; the network goes on ringing the other devices
   and ends the call itself (a CANCEL when one answers or the caller
   hangs up). Not held back: a 3xx, the 487 after the network's CANCEL,
   and errors before any 1xx or before Asterisk has a session for the
   call (overload 503, 420/488 from the INVITE's checks). Without other
   devices the caller hears ringing until the network gives up or goes
   to its voicemail. Each held-back answer keeps its transaction for
   64*T1 (32 s by default), on UDP with a CRLFCRLF in place of each retransmission.

   Video calls (GSMA IR.94, H.264) need `h264` in the `allow =` of the
   line's endpoint and of the other side's (Asterisk passes video
   through, it does not transcode it), and phones that send video. With
   that the line registers with `;video` and takes and makes video calls:
   the network's video in RTP/AVPF reaches Asterisk as RTP/AVP (the
   endpoint keeps `use_avpf = no`, the voice is RTP/AVP), our video goes
   out in the profile the network used, RTP/AVPF with NACK/PLI/FIR
   feedback when it is ours to choose, with b=AS (`video_as`) and an
   H.264 fmtp (`video_fmtp`). `video = no` turns it off for a line or a
   SIM. Telekom DE refuses any INVITE with a video stream, even one with
   port 0 (488, 2026-12-20): its SIMs default to `video = no`. Another
   network that does so is learned: after a 488 to a video offer the
   next call to the same number goes without video, and when that is
   answered, that number gets no video offers any more; when it
   happens with a second number, the SIM offers no video from then on
   (one number alone may be a callee's phone). That is kept per IMSI in
   AstDB, across restarts, and
   `ims show config` says so; `database deltree ims/video_refused` and a
   module reload forget it. Vodafone DE
   takes the video offer; between Vodafone DE and Telekom DE the video
   is refused (port 0), the call stays a voice call.
   The endpoint is shared by the lines through the template: put `h264`
   into the line's own endpoint section to have video on one line only.
   Keep it out of the endpoint of a line with `video = no`: its calls
   start without video, but a bridged phone that adds video later makes
   Asterisk re-offer it (with port 0 there), and Telekom DE refuses that
   re-INVITE too. A `;` in `video_fmtp` is written `\;` (Asterisk's
   comment character).

   SMS over IP (TS 24.341). Sending is on (`sms_send = yes`): in the
   dialplan

       same => n,Set(MESSAGE(body)=Hello)
       same => n,MessageSend(ims:+4917...@line0)

   (`ims:<number>@<line or endpoint>`; `ims:<number>` takes the first
   registered line), and `ims send sms line0 <number> <text>` on the
   CLI. Text is sent in GSM 7-bit, or UCS-2 when it needs to be, in up
   to 16 parts. The SMS centre is `smsc` (known for Telekom, Vodafone
   and O2 DE; else set it), `sms_psi` a Request-URI instead of
   `tel:<smsc>` where the operator wants one. Receiving is off
   (`sms_receive = no`): the line does not register `+g.3gpp.smsip`, and
   the network keeps delivering SMS to the modem, where wwand has them
   as before. With `sms_receive = yes` they come to Asterisk instead:
   into the endpoint's `message_context` (else its `context`), EXTEN
   the line's `exten` (else its number), `MESSAGE(from)` the sender,
   variables `IMS_LINE`, `SMS_TIMESTAMP`, `SMS_CENTRE`; a concatenated
   SMS once all parts are in (after 10 minutes as it is). Only then is
   the SMS centre's answer to a sent SMS known: the network sends it
   only to a contact with `+g.3gpp.smsip`, so with `sms_receive = no`
   `MessageSend` reports success when the network took the SMS (202),
   even when the SMS centre refuses it afterwards (a SIM barred from
   SMS: RP-ERROR cause 10, seen with a Telekom DE SIM). Vodafone DE:
   both ways, 2026-12-20.

   Emergency numbers are refused: this line cannot make emergency calls
   (no emergency registration, TS 24.229 5.1.6).

   A caller ID with restricted presentation (CLIR, e.g.
   `Set(CALLERID(pres)=prohib)`) goes out as an anonymous From with
   `Privacy: id`; the network still gets the line's identity in
   P-Preferred-Identity.

4. Load it:

       asterisk -rx 'dialplan reload'                   # 'ael reload' for extensions.ael
       asterisk -rx 'module load res_pjsip_ims.so'      # or restart Asterisk
       asterisk -rx 'ims show lines'

   `ims show lines` shows the registration, the inner address, the
   P-CSCF, the sec-agree ports and the number:

       Line     Endpoint           State                Detail
       line0    ims-line0          registered           sip:+49NNNNNNNNNN@ims.mnc002.mcc262.3gppnetwork.org, 7688 s
                inner 2001:db8::10, P-CSCF 2001:db8:1::5, slot 0 (ports uc 5062 us 5064 -> pc 33053 ps 6000), number +49NNNNNNNNNN

   The registration is refreshed 10 minutes before it ends, over the
   other client port (TS 33.203 7.4), never on the slot a call still
   uses; earlier when the reg event says the network shortened it. After
   a tunnel loss the line registers again on its own. A REGISTER without
   an answer or with a 5xx moves on to the next P-CSCF the tunnel named;
   a Retry-After of a 500/503 is waited out. AMI: action `IMSShowLines`.

## More lines

Each SIM is a line of its own, with its own tunnel, netns and ports
(line1 gets the ports 5072/5076/5074, and so on); the lines do not share
anything but charon. For a second one:

1. On its router: steps 1 to 5 of section 1 (its own login and pin).
2. `/etc/ims-netd/ims-netd.conf`: a section `[line1]` like `[line0]`, its
   own password file; `ims-netd -t`, then `systemctl restart ims-netd`
   (the running lines come back within about a minute).
3. `res_pjsip_ims.conf`: `[line1]`; `pjsip_ims.conf`: the pair
   `[ims-line1](ims-endpoint)` / `[ims-line1](ims-aor)` (the sample has
   it commented out); the dialplan for its calls; then
   `pjsip reload` and `module reload res_pjsip_ims.so`.

`ims show lines` and `ims-netctl status` list them all.

## A card reader on the host

Instead of a router's modem, a reader on the Asterisk host: `rsim-card`
(package `rsim-card`, from the same repository; PC/SC needs `pcscd`)
talks to the reader, ims-netd does the USIM on top.

    apt install rsim-card pcscd

    # /etc/ims-netd/ims-netd.conf
    [line0]
    card = rsim:pcsc:0                  ; rsim-card's spec: a PC/SC reader by
                                        ; index or a part of its name,
                                        ; phoenix:/dev/ttyUSB0, wbsm:, ...

- The card's PIN must be off: ims-netd sends no PIN, and a card that wants
  one is reported (`ims-netd -t`: "EF_IMSI needs the PIN").
- The line owns the card: nothing else may use the reader meanwhile.
- `rsim_card =` names the helper when it is not in PATH.
- No `tls_sha256`, `username` or password: they belong to `wwand:`.

## Debugging

- A line's network is a netns of its own: `ip netns exec ims-line0 ip addr`
  shows the inner address, `ip netns exec ims-line0 ip xfrm state` the
  sec-agree SAs while registered.
- The tunnel: `swanctl --list-sas` (connection `asterisk-ims<n>`).
- SIP: `pjsip set logger on` shows the line's calls; the REGISTER and the
  reg event's SUBSCRIBE go out on their own and show only their answers.
- A warning `acl.c: Cannot connect to <P-CSCF media address>: Network is
  unreachable` once per call is harmless: Asterisk looks for its own
  address towards the media peer in the host's netns, where the IMS
  network is not; the line's RTP runs in its netns.
- The host needs only IKE (UDP 500 and 4500) and ESP out and their answers
  in; behind NAT charon uses UDP 4500.
