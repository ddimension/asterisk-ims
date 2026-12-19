#!/bin/sh
# inside the live container: charon, ims-netd, Asterisk
set -eu
mkdir -p /tmp/live
chown root:root /run/creds/line0 && chmod 600 /run/creds/line0
/usr/sbin/charon-systemd > /tmp/live/charon.log 2>&1 &
i=0; while [ ! -S /run/charon.vici ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i+1)); done
/usr/sbin/ims-netd -t 2>&1 | sed -E 's/[0-9]{10,}/<n>/g' || true
/usr/sbin/ims-netd > /tmp/live/netd.log 2>&1 &
i=0; while [ ! -S /run/ims-netd/ctl ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i+1)); done
mkdir -p /var/run/asterisk && chown asterisk:asterisk /var/run/asterisk
asterisk -U asterisk -G asterisk
echo started
