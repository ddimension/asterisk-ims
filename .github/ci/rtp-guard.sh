#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# What res_pjsip_ims' RTP socket swap assumes of Asterisk, checked against
# the Asterisk of the ddimension repository (the one asterisk-ims is built
# for): test_ims_rtpguard.so in an Asterisk of its own on 127.0.0.1.
#   rtp-guard.sh <source dir>
# In the package build image (.github/ci/Dockerfile.deb: asterisk-dev-pjproject
# from the repository), as root with CAP_SYS_ADMIN for unshare(CLONE_NEWNET):
# docker run --privileged.
set -eu
src=$(cd "$1" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
d=/tmp/rtpguard
moddir=/usr/lib/x86_64-linux-gnu/asterisk/modules

rm -rf "$d"; mkdir -p "$d/etc" "$d/lib" "$d/spool" "$d/run" "$d/log" "$d/build"
# the Asterisk that the image's asterisk-dev-pjproject belongs to (the one
# the packages are built against); if the repository has moved on (a cached
# image), the current one with its headers, so that module and Asterisk match
v=$(dpkg-query -W -f '${Version}' asterisk-dev-pjproject)
apt-get update -qq
export DEBIAN_FRONTEND=noninteractive
if ! apt-get install -y -qq --no-install-recommends "asterisk=$v" "asterisk-modules=$v" >/dev/null; then
	# the packages are still built against the image's headers: say so
	# where it is seen (the run's summary), the image wants a rebuild
	echo "::warning title=rtp-guard::Asterisk $v is no longer in the repository; guarding the current one, but the packages are built against the image's $v headers. Rebuild the build image."
	apt-get install -y -qq --no-install-recommends asterisk asterisk-modules asterisk-dev asterisk-dev-pjproject >/dev/null
fi
cmake -S "$src" -B "$d/build" -DIMS_WERROR=ON >/dev/null
cmake --build "$d/build" --target test_ims_rtpguard >/dev/null
install -m 644 "$d/build/asterisk/test_ims_rtpguard.so" "$moddir/test_ims_rtpguard.so"
cp "$here"/rtp-guard/*.conf "$d/etc/"
asterisk -V

asterisk -C "$d/etc/asterisk.conf" -f -n > "$d/log/console" 2>&1 &
pid=$!
ax() { asterisk -C "$d/etc/asterisk.conf" -rx "$1"; }
fail() { echo "FAIL: $*"; cat "$d/log/console" | tail -40; kill "$pid" 2>/dev/null || true; exit 1; }
i=0
until ax "core waitfullybooted" >/dev/null 2>&1; do
	i=$((i + 1)); [ $i -lt 60 ] || fail "Asterisk did not start"; sleep 1
done
ax "module show like rtpguard" | grep -q test_ims_rtpguard || fail "test_ims_rtpguard.so not loaded"

out=$(ax "ims rtpguard swap"); echo "$out"
echo "$out" | grep -q "^PASS swap" || fail "swap"

# the callee answers and waits 3 s; ask 1.5 s into the call: both sides'
# RTP instances (caller: offer, callee: answer) must still have the
# sockets they had when their SDP went out, none bad
ax "channel originate PJSIP/answer@out application Wait 3" || true
sleep 1.5
out=$(ax "ims rtpguard sip"); echo "sip (in the call): $out"
echo "$out" | awk 'NR == 1 && $5 == "kept" { ok = $2 >= 2 && $4 == 0 && $6 >= 2 } END { exit !ok }' || fail "sip: $out"
# after the hangup: still nothing bad (a later SDP, a reopened socket)
sleep 4
out=$(ax "ims rtpguard sip"); echo "sip (after the call): $out"
echo "$out" | awk 'NR == 1 && $5 == "kept" { ok = $2 >= 2 && $4 == 0 } END { exit !ok }' || fail "sip: $out"
echo "PASS sip"

ax "core stop now" >/dev/null 2>&1 || true
wait "$pid" 2>/dev/null || true
echo "rtp-guard: all passed"
