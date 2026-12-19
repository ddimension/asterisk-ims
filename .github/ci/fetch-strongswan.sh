#!/bin/sh
# Download Debian's current strongSwan source package (.dsc and its
# tarballs) into <dir>: the component swsrc of the package. Runs as root in
# the image from Dockerfile.deb (apt-get update needs it); <uid:gid> owns
# the result.
#
#   fetch-strongswan.sh <dir> <uid:gid>
set -eu
mkdir -p "$1"
rm -f "$1"/strongswan_*     # one source package in it, the current one
apt-get update -qq
cd "$1"
apt-get source --download-only -qq strongswan
chown -R "$2" .
ls -la
