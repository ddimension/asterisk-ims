#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The rsim: backend end to end: ims-netctl -> ims-netd -> fake_rsim_card.py
# (rsim-card's protocol over a stand-in USIM).
#
#   card-rsim-test.sh IMS_NETD IMS_NETCTL FAKE_RSIM WORKDIR
set -eu

netd=$1; ctl=$2; fake=$3; work=$4
rm -rf "$work"
mkdir -p "$work"
chmod 700 "$work"
fail=0
pid=""

cleanup() { [ -n "$pid" ] && kill "$pid" 2>/dev/null; wait 2>/dev/null || true; }
trap cleanup EXIT

check() { if [ "$1" = 0 ]; then echo "ok   $2"; else echo "FAIL $2"; fail=1; fi; }
rep() { printf "$1%.0s" $(seq "$2"); }

# the helper: python3 -I on the stand-in (rsim_card wants a program)
cat > "$work/rsim-card" <<EOS
#!/bin/sh
exec python3 -I "$fake" "\$@"
EOS
chmod 755 "$work/rsim-card"

cat > "$work/ims-netd.conf" <<EOS
[general]
socket = $work/run/ctl
group = $(id -g)
tunnel = no

[line0]
card = rsim:pcsc:0
rsim_card = $work/rsim-card

[pinned]
card = rsim:pin
rsim_card = $work/rsim-card

[noefdir]
card = rsim:noefdir
rsim_card = $work/rsim-card
EOS

rc=0
"$netd" -t -c "$work/ims-netd.conf" > "$work/check.out" 2>&1 && rc=1
grep -q "^ok .*\[line0\] card .*SIM of 001/01 (MNC 2 digits)" "$work/check.out" || rc=1
grep -q "^FAIL .*\[pinned\] card" "$work/check.out" || rc=1
check $rc "ims-netd -t: the reader's card read, a PIN-locked one reported"
[ $rc = 0 ] || cat "$work/check.out"

"$netd" -c "$work/ims-netd.conf" 2> "$work/netd.log" &
pid=$!
i=0; while [ ! -S "$work/run/ctl" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done
c() { "$ctl" -s "$work/run/ctl" "$@"; }

out=$(c identity line0 2>&1) || true
rc=0; echo "$out" | grep -q '^imsi=001010000000001 iccid=89000000000000000019 mnc_digits=2' || rc=1
check $rc "identity: IMSI, ICCID and the MNC length from the card"

out=$(c identity noefdir 2>&1) || true
rc=0; echo "$out" | grep -q '^imsi=001010000000001 ' || rc=1
check $rc "no EF_DIR: the USIM by its partial AID"

rc=0; out=$(c identity pinned 2>&1) && rc=1
[ "$out" = "ERR not_allowed" ] || rc=1
grep -q "PIN" "$work/netd.log" || rc=1
check $rc "a card that wants its PIN: not_allowed, said so in the log"

nai="0001010000000001@nai.epc.mnc001.mcc001.3gppnetwork.org"
out=$(c aka "$nai" $(rep 11 16) $(rep 00 16) 2>&1) || true
want=$(printf 'RES %s\nCK %s\nIK %s' "$(rep a1 8)" "$(rep c1 16)" "$(rep d1 16)")
rc=0; [ "$out" = "$want" ] || rc=1
check $rc "aka: AUTHENTICATE through 61xx/GET RESPONSE, RES/CK/IK"

out=$(c aka 001010000000001 $(rep 22 16) $(rep 00 16) 2>&1) || true
rc=0; [ "$out" = "AUTS $(rep e1 14)" ] || rc=1
check $rc "aka out of sync: AUTS"

rc=0; out=$(c aka 001010000000001 $(rep 44 16) $(rep 00 16) 2>&1) && rc=1
[ "$out" = "ERR mac" ] || rc=1
check $rc "aka refused by the card (9862): ERR mac"

rc=0; grep -qiE 'a1a1|c1c1|d1d1|e1e1|001010000000001' "$work/netd.log" && rc=1
check $rc "the log holds no keys, RES, AUTS or IMSI"

if [ "$fail" = 0 ]; then echo PASSED; else echo "--- ims-netd log"; cat "$work/netd.log"; echo FAILED; fi
exit "$fail"
