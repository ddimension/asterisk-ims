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

## 1. On the router

1. wwand 1.10 or later with `wwand-simauth`, and uhttpd with HTTPS and
   `uhttpd-mod-ubus` (LuCI's usual setup):

       apk add wwand-simauth        # opkg install on older images

2. An rpcd login that may only use `wwand.simauth`. The ACL group
   `wwand-simauth` comes with the package. The password is stored as a
   SHA-512 crypt hash, never in clear text:

       pw_hash=$(openssl passwd -6)          # type the password twice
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

   (`-inform der` if the file is DER.)

## 2. On the Asterisk host

1. The packages from the ddimension repository
   (<https://ddimension.github.io/debian_repository>):

       apt install ims-netd strongswan-ims-plugins

   (`asterisk-ims`, the Asterisk modules that register the line and
   carry its calls, follows with phase 1 and 2 of docs/plan.md; until
   then ims-netd brings the tunnel up and keeps it up.)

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

2. The router's fingerprint, seen from here, must match step 1.5:

       openssl s_client -connect 192.0.2.1:443 </dev/null 2>/dev/null |
         openssl x509 -noout -fingerprint -sha256

3. The password, readable by root only:

       install -d -m 700 /etc/ims-netd/credentials
       (umask 077; cat > /etc/ims-netd/credentials/line0)   # type it, then Ctrl-D

   ims-netd refuses a password file others may read. As an alternative,
   a systemd credential: `LoadCredential=` in a drop-in for
   `ims-netd.service` and `password_credential =` in the line.

4. `/etc/ims-netd/ims-netd.conf`, one section per line:

       [line0]
       card = wwand:https://192.0.2.1/ubus#modem=wwmodem0
       tls_sha256 = AA:BB:...:FF
       username = asterisk
       password_file = /etc/ims-netd/credentials/line0

   Everything else is derived from the SIM: the NAI, the ePDG
   (`epdg.epc.mnc<MNC>.mcc<MCC>.pub.3gppnetwork.org`), the IMS domain.
   `epdg =` overrides the ePDG, for an operator whose 3GPP name does not
   resolve publicly.

   With `asterisk-ims` (phase 1) also, in `[general]`:

       group = asterisk

   so that Asterisk may use the control socket (`/run/ims-netd/ctl`
   becomes 0660 for the group). `aka`, which hands out CK and IK, stays
   with root (charon).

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

## Debugging

- A line's network is a netns of its own: `ip netns exec ims-line0 ip addr`
  shows the inner address, `ip netns exec ims-line0 ip xfrm state` the
  sec-agree SAs while registered.
- The tunnel: `swanctl --list-sas` (connection `asterisk-ims<n>`).
- The host needs only IKE (UDP 500 and 4500) and ESP out and their answers
  in; behind NAT charon uses UDP 4500.
