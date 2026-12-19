#!/bin/bash
# Build the asterisk-ims Debian packages from this tree. The orig tarball is
# the tree at HEAD without debian/ and .github/ (git archive: only what is
# committed goes in); the component swsrc is Debian's strongSwan source,
# unpacked and patched from the .dsc that fetch-strongswan.sh downloaded.
# Then source + binary packages and lintian (informational). Runs inside
# the image from .github/ci/Dockerfile.deb.
#
#   build-package.sh <repo> <strongswan source dir> <outdir>
set -euo pipefail
REPO=$(realpath "$1"); SWDL=$(realpath "$2"); OUT=$(realpath -m "$3")
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT

NAME=$(sed -n '1s/^\([^ ]*\) .*/\1/p' "$REPO/debian/changelog")
VER=$(sed -n '1s/^[^ ]* (\([^)]*\)).*/\1/p' "$REPO/debian/changelog")
UP=${VER%-*}; UP=${UP#*:}

git config --global --add safe.directory "$REPO"
git -C "$REPO" archive --format=tar --prefix="$NAME-$UP/" HEAD -- . ':!debian' ':!.github' \
	| xz -T0 > "$WORK/${NAME}_${UP}.orig.tar.xz"

echo "::group::strongSwan source"
dsc=$(ls "$SWDL"/strongswan_*.dsc)
[ "$(echo "$dsc" | wc -l)" = 1 ] || { echo "one strongswan .dsc expected in $SWDL" >&2; exit 1; }
# The upstream version names the strongSwan it is built with
# (<ours>+sw<Debian's strongSwan version, - and + as .>), so that a new
# strongSwan is a new orig tarball, never one of the same name with other
# content (an APT pool refuses that)
SWVER=$(sed -n 's/^Version: //p' "$dsc")
SWTAG=sw$(echo "$SWVER" | tr -- '-+:' '...')
case "$UP" in
*+"$SWTAG") ;;
*)	echo "debian/changelog: the upstream version $UP must end in +$SWTAG (Debian's strongSwan is $SWVER now): add a changelog entry" >&2
	exit 1 ;;
esac
mkdir -p "$WORK/sw"
(cd "$WORK/sw" && dpkg-source --no-check -x "$dsc" swsrc)
tar -C "$WORK/sw" -cJf "$WORK/${NAME}_${UP}.orig-swsrc.tar.xz" swsrc
echo "$(basename "$dsc")"
echo "::endgroup::"

tar -C "$WORK" -xJf "$WORK/${NAME}_${UP}.orig.tar.xz"
tar -C "$WORK/$NAME-$UP" -xJf "$WORK/${NAME}_${UP}.orig-swsrc.tar.xz"
cp -a "$REPO/debian" "$WORK/$NAME-$UP/"

echo "::group::dpkg-buildpackage"
(cd "$WORK/$NAME-$UP" && dpkg-buildpackage -us -uc -sa -j"$(nproc)")
echo "::endgroup::"

mkdir -p "$OUT"
find "$WORK" -maxdepth 1 \( -name '*.deb' -o -name '*.ddeb' -o -name '*.dsc' -o -name '*.tar.*' \
	-o -name '*.changes' -o -name '*.buildinfo' \) -exec cp -L {} "$OUT/" \;

echo "::group::lintian (informational)"
lintian --no-tag-display-limit "$OUT"/*.changes || true
echo "::endgroup::"
ls -la "$OUT"
