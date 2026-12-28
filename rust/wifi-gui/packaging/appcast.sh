#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Signs WiFiBandit's Sparkle feed.
#
#   rust/wifi-gui/packaging/appcast.sh
#
# Copies this release's disk image (dist/WiFiBandit-<version>.dmg, never
# WiFiBandit-latest.dmg) into dist/updates/, then runs Sparkle's
# generate_appcast with the EdDSA key in the login keychain
# (bin/generate_keys --account wifi-bandit; SPARKLE_ACCOUNT or
# SPARKLE_ED_KEY_FILE to change where the key comes from). It writes:
#
#   dist/updates/appcast.xml   the feed, with each DMG's signature
#   website/appcast.xml        the copy to publish, when website/ is present
#
# Run it after the DMGs are on their release tags: every enclosure points at
# https://github.com/wifi-bandit/wifi-bandit/releases/download/v<version>/
# and an installed copy refuses anything the key in packaging/Info.plist did
# not sign. Publish only once the feed names the files that are there.
#
# The key is not in the repository. Export it for backup, once:
#   <sparkle>/bin/generate_keys --account wifi-bandit -x wifi-bandit-updates.key
# and import it on another Mac with -f. Never commit or print it.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../../.." && pwd)"
# shellcheck disable=SC1091
[ -f "$HERE/release.env" ] && . "$HERE/release.env"
DIST="$REPO/dist"
# shellcheck source=sparkle.sh
. "$HERE/sparkle.sh"

say() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
die() { printf '%s\n' "$*" >&2; exit 1; }

VERSION="${VERSION:-$(sed -n 's/^version = "\(.*\)"/\1/p' "$HERE/../Cargo.toml" | head -1)}"
[ -f "$DIST/WiFiBandit-$VERSION.dmg" ] ||
	die "no dist/WiFiBandit-$VERSION.dmg: run rust/wifi-gui/package.sh first"

UPDATES="$DIST/updates"
mkdir -p "$UPDATES"
# The feed already in this directory is reused, so generate_appcast knows what
# it has published; only this release's archive is added. --download-url-prefix
# is the tag this DMG will be uploaded to.
cp -p "$DIST/WiFiBandit-$VERSION.dmg" "$UPDATES/"

SPARKLE="$(sparkle_dir)"
KEY_ARGS=(--account "$SPARKLE_ACCOUNT")
[ -n "${SPARKLE_ED_KEY_FILE:-}" ] && KEY_ARGS=(--ed-key-file "$SPARKLE_ED_KEY_FILE")

say "Sign the feed for $VERSION"
# --maximum-versions 1: the feed keeps the newest item (per branch point) and
# nothing else. generate_appcast applies --download-url-prefix to every entry
# it keeps, so old entries would point at the newest release tag, where their
# DMG does not exist. Installed copies compare CFBundleVersion with the newest
# item anyway, and Sparkle shows that item's release notes.
# --maximum-deltas 0: a delta file would have to be uploaded to the release
# beside the DMG, and the release here uploads one file. Full DMGs are the
# contract; deltas are an optimisation for later.
# -o is a file name resolved against the working directory, not the archives
# directory, so run it from inside dist/updates.
(
	cd "$UPDATES"
	"$SPARKLE/bin/generate_appcast" "${KEY_ARGS[@]}" \
		--maximum-deltas 0 \
		--maximum-versions 1 \
		--download-url-prefix \
		"https://github.com/wifi-bandit/wifi-bandit/releases/download/v$VERSION/" \
		--link "https://wifi-bandit.github.io" \
		-o appcast.xml "$UPDATES"
)

FEED="$UPDATES/appcast.xml"
[ -s "$FEED" ] || die "generate_appcast wrote no $FEED"
grep -q "<sparkle:version>$VERSION</sparkle:version>" "$FEED" ||
	die "$FEED has no item for $VERSION"
grep -q "releases/download/v$VERSION/WiFiBandit-$VERSION.dmg" "$FEED" ||
	die "$FEED does not point $VERSION at the v$VERSION release"
grep -q 'sparkle:edSignature="' "$FEED" ||
	die "$FEED is unsigned: installed copies would refuse the update"

if [ -d "$REPO/website" ]; then
	install -m 644 "$FEED" "$REPO/website/appcast.xml"
	say "Wrote $FEED and website/appcast.xml"
else
	say "Wrote $FEED (no website/ checkout: publish it as /appcast.xml)"
fi
