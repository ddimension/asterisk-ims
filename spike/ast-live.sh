#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Live test of res_pjsip_ims: charon, ims-netd and Asterisk (with the
# module of the local build) in one privileged container, the SIM in a
# router with wwand.simauth (ast-live/ims-netd.conf: set the router's
# address and certificate fingerprint there first).
#
#   ast-live.sh up        start the container (the password: see below)
#   ast-live.sh start     charon, ims-netd, Asterisk inside
#   ast-live.sh mod       copy a new build of the module in and reload it
#   ast-live.sh down      remove the container (the tunnel goes down)
#
# The rpcd password is not handled here: copy it into the running
# container as /run/creds/line0 (a tmpfs), e.g. from a secret store.
set -eu

here=$(cd "$(dirname "$0")/.." && pwd)
img=${IMS_LIVE_IMAGE:-asterisk-ims-live:trixie}
name=ims-ast-live
mod=/vol/release/asterisk-ims/astbuild/asterisk/res_pjsip_ims.so
moddir=/usr/lib/x86_64-linux-gnu/asterisk/modules
cfg=$here/spike/ast-live

case "${1:-}" in
up)
	docker rm -f "$name" >/dev/null 2>&1 || true
	set --
	for f in pjsip.conf pjsip_ims.conf res_pjsip_ims.conf extensions.conf logger.conf modules.conf rtp.conf; do
		set -- "$@" -v "$cfg/asterisk/$f:/etc/asterisk/$f:ro"
	done
	docker run -d --name "$name" --privileged --tmpfs /run/creds:mode=0700 \
		-v "$cfg/ims-netd.conf:/etc/ims-netd/ims-netd.conf:ro" \
		-v "$cfg/zz-live.conf:/etc/strongswan.d/zz-live.conf:ro" \
		-v "$cfg/inner.sh:/live.sh:ro" \
		"$@" "$img" sleep infinity >/dev/null
	docker cp "$mod" "$name:$moddir/res_pjsip_ims.so"
	echo "container $name up"
	;;
mod)
	# a new build of the module into the running Asterisk
	docker cp "$mod" "$name:$moddir/res_pjsip_ims.so"
	docker exec "$name" asterisk -rx "module unload res_pjsip_ims.so"
	sleep 2
	docker exec "$name" asterisk -rx "module load res_pjsip_ims.so"
	;;
start)
	docker exec "$name" sh /live.sh
	;;
down)
	docker exec "$name" sh -c 'asterisk -rx "core stop now" >/dev/null 2>&1; pkill ims-netd; sleep 2' || true
	docker rm -f "$name" >/dev/null 2>&1 || true
	echo "container $name removed"
	;;
*)
	echo "usage: $0 up|start|down" >&2
	exit 2
	;;
esac
