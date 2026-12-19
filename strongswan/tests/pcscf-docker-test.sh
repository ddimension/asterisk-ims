#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# ims-pcscf against Debian's charon: a stand-in ePDG (charon, PSK, a pool
# that hands out P-CSCF addresses as RFC 7651 attributes 20/21) and the
# client with the plugin, each in a container of its own (CAP_NET_ADMIN in
# its own netns only). Checks that the client publishes the addresses in a
# state file per IKE_SA, removes it when the IKE_SA goes, and leaves
# connections without the asterisk-ims prefix alone.
#
#   pcscf-docker-test.sh PLUGIN_DIR      (libstrongswan-ims-pcscf.so there)
#
# Image: .github/ci/Dockerfile.charon (asterisk-ims-charon:trixie). Debian's
# strongswan.conf stays as it is (replacing it drops load_modular, and
# charon-systemd aborts); the plugin's own drop-in
# (strongswan/conf/ims-pcscf.conf) goes where the package puts it.
set -eu

plugins=$(cd "$1" && pwd)
here=$(cd "$(dirname "$0")/.." && pwd)
img=${IMS_CHARON_IMAGE:-asterisk-ims-charon:trixie}
tag=imspcscf$$
net=$tag-net
state=/run/strongswan-ims/pcscf
fail=0
work=$(mktemp -d)

cleanup() {
	docker rm -f "$tag-epdg" "$tag-ue" >/dev/null 2>&1 || true
	docker network rm "$net" >/dev/null 2>&1 || true
	rm -rf "$work"
}
trap cleanup EXIT

mkdir -p "$work/epdg" "$work/ue"

# logging to stderr: there is no journald in a container
printf '%s\n' 'charon-systemd {' '	filelog {' '		stderr {' '			default = 1' \
	'		}' '	}' '}' > "$work/zz-test-log.conf"

printf '%s\n' \
	'connections {' \
	'	epdg {' \
	'		version = 2' \
	'		pools = v4, v6' \
	'		local {' \
	'			auth = psk' \
	'			id = epdg.test' \
	'		}' \
	'		remote {' \
	'			auth = psk' \
	'		}' \
	'		children {' \
	'			ims {' \
	'				local_ts = 0.0.0.0/0, ::/0' \
	'			}' \
	'		}' \
	'	}' \
	'}' \
	'pools {' \
	'	v4 {' \
	'		addrs = 10.99.0.0/24' \
	'		20 = 198.51.100.1, 198.51.100.2' \
	'	}' \
	'	v6 {' \
	'		addrs = fd00:99::/120' \
	'		21 = 2001:db8::1' \
	'	}' \
	'}' \
	'secrets {' \
	'	ike {' \
	'		secret = test-only-secret' \
	'	}' \
	'}' > "$work/epdg/epdg.conf"

docker network create "$net" >/dev/null

run() { # name confdir [extra docker args]
	n=$1; c=$2; shift 2
	docker run -d --name "$tag-$n" --network "$net" --cap-add NET_ADMIN \
		-v "$c:/etc/swanctl/conf.d:ro" \
		-v "$work/zz-test-log.conf:/etc/strongswan.d/zz-test-log.conf:ro" "$@" "$img" \
		sh -c 'exec /usr/sbin/charon-systemd' >/dev/null
}

run epdg "$work/epdg"
epdg_ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$tag-epdg")

# two connections to the same ePDG: ours, and one the plugin must ignore
conn() { # name local-id
	printf '%s\n' \
		"	$1 {" \
		'		version = 2' \
		"		remote_addrs = $epdg_ip" \
		'		vips = 0.0.0.0, ::' \
		'		local {' \
		'			auth = psk' \
		"			id = $2" \
		'		}' \
		'		remote {' \
		'			auth = psk' \
		'			id = epdg.test' \
		'		}' \
		'		children {' \
		"			$1 {" \
		'				remote_ts = 0.0.0.0/0, ::/0' \
		'			}' \
		'		}' \
		'	}'
}
{
	echo 'connections {'
	conn asterisk-ims0 ue.test
	conn other0 other.test
	echo '}'
	printf '%s\n' 'secrets {' '	ike {' '		secret = test-only-secret' '	}' '}'
} > "$work/ue/ue.conf"

run ue "$work/ue" \
	-v "$plugins/libstrongswan-ims-pcscf.so:/usr/lib/ipsec/plugins/libstrongswan-ims-pcscf.so:ro" \
	-v "$here/conf/ims-pcscf.conf:/etc/strongswan.d/charon/ims-pcscf.conf:ro"
sleep 2

check() { # rc message
	if [ "$1" = 0 ]; then echo "ok   $2"; else echo "FAIL $2"; fail=1; fi
}

for c in epdg ue; do
	if ! docker exec "$tag-$c" swanctl --load-all >/dev/null 2>&1; then
		echo "FAIL swanctl --load-all in $c"
		docker logs "$tag-$c" 2>&1 | tail -20
		exit 1
	fi
done

rc=0; docker logs "$tag-ue" 2>&1 | grep -q "loaded plugins:.* ims-pcscf" || rc=1
check $rc "charon loads ims-pcscf"

rc=0; docker exec "$tag-ue" swanctl --initiate --child asterisk-ims0 >/dev/null 2>&1 || rc=1
check $rc "the tunnel comes up"

uid=$(docker exec "$tag-ue" swanctl --list-sas --ike asterisk-ims0 --raw 2>/dev/null |
	grep -o 'uniqueid=[0-9]*' | head -1 | cut -d= -f2)  # the IKE_SA's, before its CHILD_SAs'
echo "     IKE_SA asterisk-ims0 uniqueid $uid; state files: $(docker exec "$tag-ue" ls "$state" | tr '\n' ' ')"
content=$(docker exec "$tag-ue" cat "$state/asterisk-ims0-$uid" 2>/dev/null || true)
echo "$content" | sed 's/^/     | /'
want=$(printf '%s\n' 198.51.100.1 198.51.100.2 2001:db8::1 | sort)
rc=0; [ -n "$uid" ] && [ "$(echo "$content" | sort)" = "$want" ] || rc=1
check $rc "the IKE_SA's state file (named by vici's uniqueid) holds the three P-CSCFs"

# an IKE rekey: the attributes go to the new IKE_SA (a new unique id)
docker exec "$tag-ue" swanctl --rekey --ike asterisk-ims0 >/dev/null 2>&1 || true
sleep 2
uid2=$(docker exec "$tag-ue" swanctl --list-sas --ike asterisk-ims0 --raw 2>/dev/null |
	grep -o 'uniqueid=[0-9]*' | head -1 | cut -d= -f2)  # the IKE_SA's, before its CHILD_SAs'
files=$(docker exec "$tag-ue" ls "$state" | tr '\n' ' ')
echo "     after the rekey: uniqueid $uid2; state files: $files"
content=$(docker exec "$tag-ue" cat "$state/asterisk-ims0-$uid2" 2>/dev/null || true)
rc=0; [ -n "$uid2" ] && [ "$uid2" != "$uid" ] && [ "$(echo "$content" | sort)" = "$want" ] &&
	[ "$files" = "asterisk-ims0-$uid2 " ] || rc=1
check $rc "after an IKE rekey the file carries the new uniqueid, the old one is gone"

rc=0; docker exec "$tag-ue" swanctl --initiate --child other0 >/dev/null 2>&1 || rc=1
check $rc "a second tunnel, other0, comes up"
rc=0; docker exec "$tag-ue" ls "$state" | grep -q '^other0' && rc=1
check $rc "other0 (no asterisk-ims prefix) gets no state file"

docker exec "$tag-ue" swanctl --terminate --ike asterisk-ims0 >/dev/null 2>&1 || true
docker exec "$tag-ue" swanctl --terminate --ike other0 >/dev/null 2>&1 || true
sleep 1
left=$(docker exec "$tag-ue" ls -A "$state" 2>&1 || true)
rc=0; [ -z "$left" ] || rc=1
check $rc "the file goes with the IKE_SA (left: '$left')"

if [ "$fail" = 0 ]; then
	echo PASSED
else
	docker logs "$tag-ue" 2>&1 | tail -40
	echo FAILED
fi
exit "$fail"
