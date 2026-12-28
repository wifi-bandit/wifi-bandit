#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Builds the macOS panel and the CLI it drives, packs them into WiFiBandit.app,
# signs them with a Developer ID, and (with notarization credentials) notarizes
# and staples the app and a disk image in dist/:
#
#   WiFiBandit.app            drag to Applications
#   WiFiBandit-<version>.dmg  the app plus an Applications link
#   WiFiBandit-latest.dmg     the same, for a stable download URL
#   SHA256SUMS
#
#   rust/wifi-gui/package.sh                 build, sign, notarize, pack
#   rust/wifi-gui/package.sh --no-build      pack what target/release/ holds
#   rust/wifi-gui/package.sh --no-notarize   sign, skip notarization, still pack
#   rust/wifi-gui/package.sh --no-dmg         stop after the signed app
#
# Signing: with MACOS_SIGNING_IDENTITY set (a "Developer ID Application"
# identity in the keychain), the CLI and the app are signed with the hardened
# runtime and a secure timestamp. With notarization credentials too
# (APPLE_API_KEY_PATH, APPLE_API_KEY_ID and APPLE_API_ISSUER, or
# NOTARY_PROFILE), both the app and the disk image are notarized and stapled.
# Without an identity: signed ad hoc, and the disk image is still built.
# packaging/release.env, if present, may set these (see release.env.example).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$ROOT/../.." && pwd)"
# shellcheck disable=SC1091
[ -f "$ROOT/packaging/release.env" ] && . "$ROOT/packaging/release.env"

VERSION="${VERSION:-$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -1)}"
NAME="WiFiBandit-$VERSION"
DIST="$REPO/dist"
APP="$DIST/WiFiBandit.app"
DMG="$DIST/$NAME.dmg"
IDENTITY="${MACOS_SIGNING_IDENTITY:-}"
KEYCHAIN_ARGS=()
[ -n "${MACOS_SIGNING_KEYCHAIN:-}" ] && KEYCHAIN_ARGS=(--keychain "$MACOS_SIGNING_KEYCHAIN")
BUILD=1
NOTARIZE=1
DMG_OUT=1
for arg in "$@"; do
	case "$arg" in
	--no-build) BUILD=0 ;;
	--no-notarize) NOTARIZE=0 ;;
	--no-dmg) DMG_OUT=0 ;;
	*) echo "unknown argument: $arg" >&2; exit 2 ;;
	esac
done

say() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
NOTARY_ARGS=()
set_notary_args() {
	if [ -n "${NOTARY_PROFILE:-}" ]; then
		NOTARY_ARGS=(--keychain-profile "$NOTARY_PROFILE")
	else
		NOTARY_ARGS=(--key "$APPLE_API_KEY_PATH" --key-id "$APPLE_API_KEY_ID" \
			--issuer "$APPLE_API_ISSUER")
	fi
}
have_notary() {
	if [ -n "${NOTARY_PROFILE:-}" ]; then
		return 0
	fi
	[ -n "${APPLE_API_KEY_PATH:-}" ] && [ -n "${APPLE_API_KEY_ID:-}" ] &&
		[ -n "${APPLE_API_ISSUER:-}" ] && [ -f "$APPLE_API_KEY_PATH" ]
}
notarize() {
	set_notary_args
	local json="$DIST/notary.json"
	xcrun notarytool submit "$1" "${NOTARY_ARGS[@]}" --wait --timeout 30m \
		--output-format json > "$json" || true
	local status id
	status="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("status",""))' "$json" 2>/dev/null || true)"
	if [ "$status" != "Accepted" ]; then
		cat "$json" >&2
		id="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("id",""))' "$json" 2>/dev/null || true)"
		if [ -n "$id" ]; then
			xcrun notarytool log "$id" "${NOTARY_ARGS[@]}" >&2 || true
		fi
		echo "notarization of $1 failed" >&2
		exit 1
	fi
	rm -f "$json"
}
sign() {
	if [ -n "$IDENTITY" ]; then
		codesign --force --sign "$IDENTITY" ${KEYCHAIN_ARGS[@]+"${KEYCHAIN_ARGS[@]}"} \
			--options runtime --timestamp "$@"
	else
		codesign --force --sign - "$@"
	fi
}

if [ "$BUILD" = 1 ]; then
	say "Build"
	(cd "$ROOT/../wifi-audit" && cargo build --release)
	(cd "$ROOT" && cargo build --release)
fi
for f in "$ROOT/target/release/wifi-gui" "$ROOT/../wifi-audit/target/release/wifi-audit"; do
	[ -x "$f" ] || { echo "missing $f: build first" >&2; exit 1; }
done

say "Stage WiFiBandit.app $VERSION"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources/Licenses"
# The panel looks for wifi-audit beside its own executable first, so the CLI
# travels inside the bundle. It is the same parser the panel reads.
install -m 755 "$ROOT/target/release/wifi-gui" "$APP/Contents/MacOS/WiFiBandit"
install -m 755 "$ROOT/../wifi-audit/target/release/wifi-audit" "$APP/Contents/MacOS/wifi-audit"
install -m 644 "$ROOT/packaging/Info.plist" "$APP/Contents/Info.plist"
plutil -replace CFBundleShortVersionString -string "$VERSION" "$APP/Contents/Info.plist"
plutil -replace CFBundleVersion -string "$VERSION" "$APP/Contents/Info.plist"
install -m 644 "$ROOT/packaging/WiFiBandit.icns" "$APP/Contents/Resources/WiFiBandit.icns"
install -m 644 "$REPO/LICENSE" "$REPO/THIRD-PARTY.md" "$APP/Contents/Resources/Licenses/"
cp -R "$ROOT/../wifi-audit/radio/mt76/LICENSES" "$APP/Contents/Resources/Licenses/firmware-and-driver"
install -m 644 "$ROOT/../wifi-audit/radio/mt76/LICENSE" \
	"$ROOT/../wifi-audit/radio/mt76/ORIGIN.md" "$APP/Contents/Resources/Licenses/firmware-and-driver/"

say "Sign (${IDENTITY:-ad hoc})"
# Inside out: the CLI first, then the app that seals it.
sign "$APP/Contents/MacOS/wifi-audit"
sign "$APP/Contents/MacOS/WiFiBandit"
sign "$APP"
codesign --verify --strict --deep "$APP"

if [ "$NOTARIZE" = 1 ] && [ -n "$IDENTITY" ] && have_notary; then
	say "Notarize the app (a few minutes)"
	ditto -c -k --keepParent "$APP" "$DIST/WiFiBandit-notarize.zip"
	notarize "$DIST/WiFiBandit-notarize.zip"
	rm -f "$DIST/WiFiBandit-notarize.zip"
	xcrun stapler staple "$APP"
	spctl -a -vv -t execute "$APP"
fi

SUMS=()
if [ "$DMG_OUT" = 1 ]; then
	say "Disk image"
	STAGE="$DIST/dmg"
	rm -rf "$STAGE"
	mkdir -p "$STAGE"
	ditto "$APP" "$STAGE/WiFiBandit.app"
	ln -s /Applications "$STAGE/Applications"
	hdiutil create -volname "WiFiBandit" -srcfolder "$STAGE" -ov -format UDZO "$DMG" >/dev/null
	rm -rf "$STAGE"
	if [ -n "$IDENTITY" ]; then
		codesign --force --sign "$IDENTITY" ${KEYCHAIN_ARGS[@]+"${KEYCHAIN_ARGS[@]}"} --timestamp "$DMG"
	fi
	if [ "$NOTARIZE" = 1 ] && [ -n "$IDENTITY" ] && have_notary; then
		notarize "$DMG"
		xcrun stapler staple "$DMG"
		say "Check the disk image as a downloader gets it"
		spctl -a -vv -t open --context context:primary-signature "$DMG"
		MNT="$(mktemp -d)"
		hdiutil attach "$DMG" -nobrowse -readonly -quiet -mountpoint "$MNT"
		spctl -a -vv -t execute "$MNT/WiFiBandit.app"
		xcrun stapler validate "$MNT/WiFiBandit.app"
		hdiutil detach "$MNT" -quiet
		rmdir "$MNT" 2>/dev/null || true
	fi
	cp "$DMG" "$DIST/WiFiBandit-latest.dmg"
	SUMS+=("$NAME.dmg" "WiFiBandit-latest.dmg")
fi

if [ "${#SUMS[@]}" -gt 0 ]; then
	(cd "$DIST" && shasum -a 256 "${SUMS[@]}" > SHA256SUMS)
fi
say "Packed $VERSION"
[ -f "$DIST/SHA256SUMS" ] && cat "$DIST/SHA256SUMS"
