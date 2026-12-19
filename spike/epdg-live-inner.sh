#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Runs inside the live container (epdg-live.sh): Debian's charon with
# ext-aka/epdg-idr/ims-pcscf, and ims-netd, which does the rest itself:
# the line's netns and XFRM interface, the connection over vici, the
# monitoring. We only watch its status, try the P-CSCF from inside the
# line's netns, and stop ims-netd (which takes the tunnel down).
# Everything printed goes through mask(): no IMSI, ICCID or IMEI.
set -eu

out=/tmp/live
mkdir -p "$out"
line=asterisk-ims0

imsi=""; iccid=""; imei=""
mask() {
	sed -e "s/${imsi:-NOIMSI}/<imsi>/g" -e "s/${iccid:-NOICCID}/<iccid>/g" -e "s/${imei:-NOIMEI}/<imei>/g"
}
say() { echo "$*" | mask; }

/usr/sbin/charon-systemd 2> "$out/charon.log" &
i=0; while [ ! -S /run/charon.vici ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i+1)); done

echo "--- ims-netd -t (the admin's check)"
/usr/sbin/ims-netd -t -c /etc/ims-netd/ims-netd.conf 2>&1 | sed 's/^/      /' || true
/usr/sbin/ims-netd -c /etc/ims-netd/ims-netd.conf 2> "$out/netd.log" &
netd=$!
i=0; while [ ! -S /run/ims-netd/ctl ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i+1)); done

# for the mask only: the values never leave this script unmasked
id=$(ims-netctl identity "$line" 2>&1) || true
imsi=$(echo "$id" | sed -n 's/.*imsi=\([0-9]*\).*/\1/p')
iccid=$(echo "$id" | sed -n 's/.*iccid=\([0-9]*\).*/\1/p')
imei=$(echo "$id" | sed -n 's/.*imei=\([0-9]*\).*/\1/p')
[ -n "$imsi" ] || { say "identity failed: $id"; mask < "$out/netd.log"; exit 1; }

# up to 120 s for ims-netd to bring the tunnel up (a dry run: 45 s, it
# must give up and wait for its next attempt)
st=""
i=0
max=120; [ "${DRY:-0}" = 1 ] && max=45
while [ $i -lt $max ]; do
	st=$(ims-netctl status 2>&1 | grep "^$line " || true)
	case "$st" in *tunnel=up*) break;; esac
	sleep 1; i=$((i+1))
done
say "status after ${i} s: $st"

rc=1
case "$st" in *tunnel=up*)
	rc=0
	ns=$(echo "$st" | sed -n 's/.* netns=\([^ ]*\).*/\1/p')
	p=$(echo "$st" | sed -n 's/.* pcscf=\([^ ,]*\).*/\1/p')
	say "--- inside the line's netns $ns"
	ip netns exec "$ns" ip -br addr | sed 's/^/      /' | mask
	ip netns exec "$ns" ip route | sed 's/^/      /'
	ip netns exec "$ns" ip -6 route 2>/dev/null | sed 's/^/      /'
	if [ -n "$p" ] && [ "$p" != "-" ]; then
		case "$p" in *:*) hp="[$p]";; *) hp=$p;; esac
		if ip netns exec "$ns" timeout 5 bash -c "exec 3<>/dev/tcp/$p/5060" 2>/dev/null; then
			say "TCP to the P-CSCF $hp:5060 from the line's netns: connected"
		else
			say "TCP to the P-CSCF $hp:5060 from the line's netns: no connection within 5 s"
		fi
	fi
	say "host netns: $(ip -br link | grep -c '^ims') ims interface(s) here (expected 0)"
	if [ "${REGISTER:-0}" = 1 ]; then
		say "--- IMS REGISTER from the line's netns"
		ip netns exec "$ns" tcpdump -i ims0 -n -w "$out/ims0.pcap" 2>/dev/null &
		td=$!
		sleep 1
		python3 /ims-register.py "$line" > "$out/register.log" 2>&1 || rc=1
		mask < "$out/register.log"
		kill "$td" 2>/dev/null || true
		say "SAs in the line's netns after sa-clear: $(ip netns exec "$ns" ip xfrm state | grep -c '^src' || true); sec-agree policies in the host: $(ip xfrm policy | grep -c 'dport' || true)"
	fi
	;;
esac

kill "$netd"
i=0; while kill -0 "$netd" 2>/dev/null && [ $i -lt 100 ]; do sleep 0.1; i=$((i+1)); done
say "ims-netd stopped; IKE_SAs left: $(swanctl --list-sas 2>/dev/null | grep -c ESTABLISHED || true); netns left: $(ls /run/netns 2>/dev/null | wc -l)"

say "--- ims-netd"
mask < "$out/netd.log"
say "--- charon (IKE/EAP summary)"
grep -E "initiating IKE_SA|selected proposal|EAP|authentication of|IKE_SA .* established|CHILD_SA .* established|ext-aka|epdg-idr|ims-pcscf|received .*NOTIFY|N\(|failed|deleting IKE_SA" "$out/charon.log" | mask | head -40
exit "$rc"
