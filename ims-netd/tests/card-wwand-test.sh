#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The card path end to end, without a router: ims-netctl -> ims-netd ->
# fake_rpcd.py (wwand.simauth over HTTPS, a certificate made for the run).
#
#   card-wwand-test.sh IMS_NETD IMS_NETCTL FAKE_RPCD WORKDIR
set -eu

netd=$1; ctl=$2; fake=$3; work=$4
rm -rf "$work"
mkdir -p "$work"
chmod 700 "$work"
fail=0
pids=""

cleanup() {
	for p in $pids; do kill "$p" 2>/dev/null || true; done
	wait 2>/dev/null || true
}
trap cleanup EXIT

check() { # rc message
	if [ "$1" = 0 ]; then echo "ok   $2"; else echo "FAIL $2"; fail=1; fi
}

# the SAN matches the URL's 127.0.0.1: without a pin, only the CA check can
# refuse it, so the no-pin test fails if VERIFYPEER is ever dropped
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
	-subj /CN=router.test -addext subjectAltName=IP:127.0.0.1 \
	-keyout "$work/key.pem" -out "$work/cert.pem" 2>/dev/null
fp=$(openssl x509 -in "$work/cert.pem" -noout -fingerprint -sha256 | sed 's/.*=//')
# a second certificate: its fingerprint must be refused
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
	-subj /CN=other.test -keyout "$work/key2.pem" -out "$work/cert2.pem" 2>/dev/null
fp2=$(openssl x509 -in "$work/cert2.pem" -noout -fingerprint -sha256 | sed 's/.*=//')

pw=test-only-password
printf '%s\n' "$pw" > "$work/line.secret"
chmod 600 "$work/line.secret"

python3 -I "$fake" "$work/cert.pem" "$work/key.pem" "$work/port" asterisk "$pw" &
pids="$pids $!"
i=0; while [ ! -s "$work/port" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done
port=$(cat "$work/port")

cat > "$work/ims-netd.conf" <<EOF
; card-wwand-test.sh
[general]
socket = $work/run/ctl
group = $(id -g)
tunnel = no

[line0]
card = wwand:https://127.0.0.1:$port/ubus#modem=wwmodem1
tls_sha256 = $fp
username = asterisk
password_file = $work/line.secret   ; mode 0600
session_timeout = 600

[denied]
card = wwand:https://127.0.0.1:$port/ubus#modem=wwmodem0
tls_sha256 = $fp
username = asterisk
password_file = $work/line.secret

[wrongpin]
card = wwand:https://127.0.0.1:$port/ubus#modem=wwmodem1
tls_sha256 = $fp2
username = asterisk
password_file = $work/line.secret

[nopin]
; no tls_sha256: CA store and host name, which a self-signed certificate fails
card = wwand:https://127.0.0.1:$port/ubus#modem=wwmodem1
username = asterisk
password_file = $work/line.secret
EOF

# the admin's check: the good line passes, the wrong pin is reported
rc=0
"$netd" -t -c "$work/ims-netd.conf" > "$work/check.out" 2>&1 && rc=1
grep -q "^ok .*\[line0\] card .*SIM of 001/01 (MNC 2 digits)" "$work/check.out" || rc=1
grep -q "^FAIL .*\[wrongpin\] card" "$work/check.out" || rc=1
grep -q "^problems found" "$work/check.out" || rc=1
grep -q "001010000000001" "$work/check.out" && rc=1
check $rc "ims-netd -t: the line's card ok, the wrong pin reported, no IMSI shown"
[ $rc = 0 ] || cat "$work/check.out"

"$netd" -c "$work/ims-netd.conf" 2> "$work/netd.log" &
pids="$pids $!"
i=0; while [ ! -S "$work/run/ctl" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done

c() { "$ctl" -s "$work/run/ctl" "$@"; }

out=$(c identity line0 2>&1) || true
rc=0; echo "$out" | grep -q '^imsi=001010000000001 .*mnc_digits=2' || rc=1
check $rc "identity over HTTPS with the pinned certificate (after a session expiry: re-login)"

nai="0001010000000001@nai.epc.mnc001.mcc001.3gppnetwork.org"
out=$(c aka "$nai" $(printf '11%.0s' $(seq 16)) $(printf '00%.0s' $(seq 16)) 2>&1) || true
rep() { printf "$1%.0s" $(seq "$2"); }
want=$(printf 'RES %s\nCK %s\nIK %s' "$(rep a1 8)" "$(rep c1 16)" "$(rep d1 16)")
rc=0; [ "$out" = "$want" ] || rc=1
check $rc "aka for charon's NAI: RES/CK/IK in ext-aka's format"

out=$(c aka 001010000000001 $(printf '22%.0s' $(seq 16)) $(printf '00%.0s' $(seq 16)) 2>&1) || true
rc=0; [ "$out" = "AUTS $(printf 'e1%.0s' $(seq 14))" ] || rc=1
check $rc "aka out of sync: AUTS"

rc=0; out=$(c aka 001010000000001 $(printf '44%.0s' $(seq 16)) $(printf '00%.0s' $(seq 16)) 2>&1) && rc=1
[ "$out" = "ERR mac" ] || rc=1
check $rc "aka refused by the card: ERR mac, exit 1"

rc=0; out=$(c aka 001010000000001 $(printf '33%.0s' $(seq 16)) $(printf '00%.0s' $(seq 16)) 2>&1) && rc=1
[ "$out" = "ERR busy 250" ] || rc=1
check $rc "busy with retry_after_ms"

rc=0; out=$(c aka 001010000000002 $(printf '11%.0s' $(seq 16)) $(printf '00%.0s' $(seq 16)) 2>&1) && rc=1
[ "$out" = "ERR no_card" ] || rc=1
check $rc "an IMSI no line has: ERR no_card"

rc=0; out=$(c aka 001010000000001 zz 00 2>&1) && rc=1
[ "$out" = "ERR invalid_challenge" ] || rc=1
check $rc "malformed RAND: ERR invalid_challenge"

rc=0; out=$(c identity denied 2>&1) && rc=1
[ "$out" = "ERR not_allowed" ] || rc=1
check $rc "a modem the router does not grant: ERR not_allowed"

rc=0; out=$(c identity wrongpin 2>&1) && rc=1
[ "$out" = "ERR transport" ] || rc=1
grep -q "certificate does not match tls_sha256" "$work/netd.log" || rc=1
check $rc "a certificate that does not match the pin is refused"

rc=0; out=$(c identity nopin 2>&1) && rc=1
[ "$out" = "ERR transport" ] || rc=1
# not trusted, or (a build chroot without ca-certificates) no CA store at all
grep -qE "certificate is not trusted|no CA store on this host" "$work/netd.log" || rc=1
check $rc "without a pin a self-signed certificate is refused (CA store; its SAN matches)"

# an empty pin is a mistake, not the CA check
printf '[general]\nsocket = %s/run/ctl2\ntunnel = no\n[l]\ncard = wwand:https://127.0.0.1:%s/ubus#modem=wwmodem1\ntls_sha256 =\nusername = asterisk\npassword_file = %s/line.secret\n' \
	"$work" "$port" "$work" > "$work/empty-pin.conf"
rc=0; "$netd" -t -c "$work/empty-pin.conf" > "$work/empty-pin.out" 2>&1 && rc=1
grep -q "tls_sha256 is empty" "$work/empty-pin.out" || rc=1
check $rc "an empty tls_sha256 is a configuration error"

out=$(c status 2>&1) || true
rc=0; echo "$out" | grep -q '^line0 ' || rc=1
check $rc "status lists the lines"
rc=0
[ "$(stat -c '%a %g' "$work/run/ctl")" = "660 $(id -g)" ] || rc=1
[ "$(stat -c '%a %g' "$work/run")" = "750 $(id -g)" ] || rc=1
[ "$(stat -c '%a' "$work")" = "700" ] || rc=1
check $rc "group: the socket 0660 and its own directory 0750 for it, nothing above"

rc=0; grep -qiE 'a1a1|c1c1|d1d1|e1e1|test-only-password|001010000000001' "$work/netd.log" && rc=1
check $rc "the log holds no keys, RES, AUTS, password or IMSI"

rc=0; out=$(c aka "999990000000001@nai.epc.mnc099.mcc999.3gppnetwork.org" $(rep 11 16) $(rep 00 16) 2>&1) && rc=1
[ "$out" = "ERR invalid_challenge" ] || rc=1
check $rc "an identity with a realm but without the leading 0 is refused"

"$netd" -c "$work/ims-netd.conf" 2> "$work/netd-second.log" && rc=1 || rc=0
grep -q "another ims-netd is running" "$work/netd-second.log" || rc=1
c status >/dev/null 2>&1 || rc=1
check $rc "a second ims-netd leaves the running one's socket alone"

# the SIM swap: the first AKA swaps the card, its generation changes
out=$(c aka 001010000000001 $(rep 55 16) $(rep 00 16) 2>&1) || true
rc=0; echo "$out" | grep -q '^RES ' || rc=1
out=$(c aka 001010000000002 $(rep 11 16) $(rep 00 16) 2>&1) || true
echo "$out" | grep -q '^RES ' || rc=1
grep -q "the card changed (generation)" "$work/netd.log" || rc=1
check $rc "a swapped card (new generation) is read again: the new IMSI answers"

chmod 644 "$work/line.secret"
cat > "$work/loose.conf" <<EOF
[general]
socket = $work/ctl2
tunnel = no

[line0]
card = wwand:https://127.0.0.1:$port/ubus#modem=wwmodem1
tls_sha256 = $fp
username = asterisk
password_file = $work/line.secret
EOF
"$netd" -c "$work/loose.conf" 2> "$work/netd2.log" &
p2=$!; pids="$pids $p2"
sleep 1
rc=0; grep -q "mode 0600" "$work/netd2.log" || rc=1
check $rc "a password file others may read is refused"
kill "$p2" 2>/dev/null || true

if [ "$fail" = 0 ]; then
	echo PASSED
else
	echo "--- ims-netd log"; cat "$work/netd.log"
	echo FAILED
fi
exit "$fail"
