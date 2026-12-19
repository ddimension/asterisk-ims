#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Applies 0100-pjsip-tcp-socket-factory.patch to a pjproject source tree,
# builds pjlib/pjlib-util/pjsip and runs test-tcp-socket-factory.c against
# them, in debian:trixie.
#
#   test-tcp-socket-factory.sh <pjproject source dir> <scratch dir>
#
# The scratch dir gets a copy of the source (it is built there).
set -eu

src=$1
work=$2
here=$(cd "$(dirname "$0")" && pwd)

rm -rf "$work/pj"
mkdir -p "$work"
cp -r "$src" "$work/pj"

docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -v "$work/pj:/w" -v "$here:/p:ro" -w /w \
	asterisk-ims-build:trixie sh -c '
set -e
patch -p1 -s --forward --batch < /p/0100-pjsip-tcp-socket-factory.patch
echo "patch: applies"
./configure --disable-video --disable-sound --disable-ssl --disable-opus \
	--disable-speex-aec --disable-gsm-codec --disable-ilbc-codec > /dev/null 2>&1
# the libraries only (the test programs of pjproject are not needed); a
# build error shows its last lines
for d in pjlib pjlib-util pjsip; do
	make -C $d/build lib > /tmp/make-$d.log 2>&1 || { tail -20 /tmp/make-$d.log; exit 1; }
done
t=$(./config.guess)
uuid=; [ -e "/usr/lib/$(gcc -dumpmachine)/libuuid.so" ] && uuid=-luuid
cc -o /tmp/t /p/test-tcp-socket-factory.c -DPJ_AUTOCONF=1 \
	-Ipjlib/include -Ipjlib-util/include -Ipjsip/include \
	pjsip/lib/libpjsip-$t.a pjlib-util/lib/libpjlib-util-$t.a pjlib/lib/libpj-$t.a \
	-lpthread -lm $uuid
/tmp/t
'
