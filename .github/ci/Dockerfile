# SPDX-License-Identifier: GPL-2.0-only
# Build image for asterisk-ims: Debian trixie with what ims-netd and the
# strongSwan plugins need. The plugins are built against Debian's own
# strongSwan source, configured with Debian's flags (ABI of the installed
# charon).
ARG DIST=trixie
FROM debian:${DIST}

RUN sed -i 's/^Types: deb$/Types: deb deb-src/' /etc/apt/sources.list.d/debian.sources \
 && apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
	build-essential cmake pkg-config dpkg-dev devscripts ca-certificates \
	libcurl4-openssl-dev libjson-c-dev libssl-dev libpcsclite-dev \
 && DEBIAN_FRONTEND=noninteractive apt-get build-dep -y strongswan \
 && rm -rf /var/lib/apt/lists/*
