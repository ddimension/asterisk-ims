#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The live spike: a VoWiFi tunnel from this host to the SIM's home ePDG,
# the SIM in a router running wwand.simauth (the Chateau, E392).
#
#   epdg-live.sh PASSWORD_FILE
#
#   DRY=1: a dry run against 192.0.2.1 (nobody answers): netns, interface,
#          vici and the monitoring, no AKA, no IMS; sipd stays on.
#   MODEM=wwmodem0: the card of that modem (default wwmodem1, the E392)
#   SIPD=keep: leave sipd on (its line uses another SIM than MODEM's)
#   REGISTER=1: once the tunnel is up, an IMS REGISTER from the line's netns
#          (spike/ims-register.py: 401, sec-agree, 200, de-REGISTER)
#
# Runs Debian's charon and ims-netd in a privileged container (ims-netd
# makes the line's netns: CAP_SYS_ADMIN); ims-netd sets the tunnel up over
# vici and watches it. Before: the wwand-ims sipd line on the Chateau is stopped
# (one IMS registration of the SIM at a time); after: started again. The
# password file (the rpcd login 'asterisk') is copied for the run and
# removed. Prints no IMSI, ICCID or IMEI.
set -eu

pwsrc=$1
here=$(cd "$(dirname "$0")/.." && pwd)
build=/vol/release/asterisk-ims/build/ims-netd
plugins=/vol/release/asterisk-ims/strongswan/plugins-build
work=/vol/release/asterisk-ims/spike/epdg-live
router=root@192.168.203.245
img=${IMS_CHARON_IMAGE:-asterisk-ims-charon:trixie}
name=ims-epdg-live

sipd_stopped=0
cleanup() {
	docker rm -f "$name" >/dev/null 2>&1 || true
	rm -rf "$work/creds"
	if [ "$sipd_stopped" = 1 ]; then
		ssh -o BatchMode=yes -o ConnectTimeout=8 "$router" /etc/init.d/wwand-ims-sipd start &&
			echo "Chateau: sipd started again" || echo "Chateau: STARTING sipd FAILED"
	fi
}
trap cleanup EXIT INT TERM

rm -rf "$work"
mkdir -p "$work/creds" "$work/etc"
chmod 700 "$work" "$work/creds"
cp "$pwsrc" "$work/creds/line0-rpcd"
chmod 600 "$work/creds/line0-rpcd"

cat > "$work/etc/ims-netd.conf" <<'EOF'
[asterisk-ims0]
card = wwand:https://192.168.203.245/ubus#modem=MODEM
tls_sha256 = EE:96:0D:DF:1C:C6:4C:51:B0:E5:57:58:65:B2:42:1A:5D:40:AB:F8:34:AD:10:B2:E0:6C:D8:22:C8:B4:33:01
username = asterisk
password_credential = line0-rpcd
EOF
dry=${DRY:-0}
sed -i "s/#modem=MODEM/#modem=${MODEM:-wwmodem1}/" "$work/etc/ims-netd.conf"
echo "card: ${MODEM:-wwmodem1} on the Chateau"
[ "$dry" = 1 ] && echo "epdg = 192.0.2.1" >> "$work/etc/ims-netd.conf"

# charon's own settings for the test (one setting per line)
# (the production settings come from strongswan/conf/asterisk-ims.conf)
printf '%s\n' 'charon-systemd {' \
	'	filelog {' '		stderr {' '			default = 1' '			ike = 1' \
	'		}' '	}' '}' > "$work/etc/zz-live.conf"

if [ "$dry" != 1 ] && [ "${SIPD:-stop}" != keep ]; then
	ssh -o BatchMode=yes -o ConnectTimeout=8 "$router" /etc/init.d/wwand-ims-sipd stop
	sipd_stopped=1
	echo "Chateau: sipd stopped"
fi

docker run -d --name "$name" --privileged \
	-e CREDENTIALS_DIRECTORY=/run/creds \
	-v "$work/creds:/run/creds:ro" \
	-v "$work/etc/ims-netd.conf:/etc/ims-netd/ims-netd.conf:ro" \
	-v "$build/ims-netd:/usr/sbin/ims-netd:ro" \
	-v "$build/ims-netctl:/usr/sbin/ims-netctl:ro" \
	-v "$plugins/libstrongswan-ims-pcscf.so:/usr/lib/ipsec/plugins/libstrongswan-ims-pcscf.so:ro" \
	-v "$plugins/libstrongswan-ext-aka.so:/usr/lib/ipsec/plugins/libstrongswan-ext-aka.so:ro" \
	-v "$plugins/libstrongswan-epdg-idr.so:/usr/lib/ipsec/plugins/libstrongswan-epdg-idr.so:ro" \
	-v "$here/strongswan/conf/ims-pcscf.conf:/etc/strongswan.d/charon/ims-pcscf.conf:ro" \
	-v "$here/strongswan/conf/ext-aka.conf:/etc/strongswan.d/charon/ext-aka.conf:ro" \
	-v "$here/strongswan/conf/epdg-idr.conf:/etc/strongswan.d/charon/epdg-idr.conf:ro" \
	-v "$work/etc/zz-live.conf:/etc/strongswan.d/zz-live.conf:ro" \
	-v "$here/strongswan/conf/asterisk-ims.conf:/etc/strongswan.d/asterisk-ims.conf:ro" \
	-v "$here/spike/epdg-live-inner.sh:/live.sh:ro" \
	-v "$here/spike/ims-register.py:/ims-register.py:ro" \
	"$img" sleep infinity >/dev/null

rc=0
docker exec -e DRY="$dry" -e REGISTER="${REGISTER:-0}" "$name" sh /live.sh || rc=$?
exit "$rc"
