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
# Sparkle.framework (pinned, unpacked into dist/sparkle/) travels inside the
# app and is re-signed with it. That is what lets an installed copy update
# itself from the appcast that packaging/appcast.sh writes.
#
#   rust/wifi-gui/package.sh                 build both architectures, sign, notarize, pack
#   rust/wifi-gui/package.sh --arch arm64    Apple silicon only
#   rust/wifi-gui/package.sh --arch x86_64   Intel only
#   rust/wifi-gui/package.sh --no-build      pack what target/<triple>/release/ holds
#   rust/wifi-gui/package.sh --no-notarize   sign, skip notarization, still pack
#   rust/wifi-gui/package.sh --no-dmg         stop after the signed app
#
# The default is a universal app: both slices in one binary, one signature.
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
# shellcheck source=packaging/sparkle.sh
. "$ROOT/packaging/sparkle.sh"
IDENTITY="${MACOS_SIGNING_IDENTITY:-}"
KEYCHAIN_ARGS=()
[ -n "${MACOS_SIGNING_KEYCHAIN:-}" ] && KEYCHAIN_ARGS=(--keychain "$MACOS_SIGNING_KEYCHAIN")
BUILD=1
NOTARIZE=1
DMG_OUT=1
ARCH=universal
while [ "$#" -gt 0 ]; do
	case "$1" in
	--no-build) BUILD=0; shift ;;
	--no-notarize) NOTARIZE=0; shift ;;
	--no-dmg) DMG_OUT=0; shift ;;
	--arch)
		[ "$#" -ge 2 ] || { echo "--arch needs a value" >&2; exit 2; }
		ARCH="$2"; shift 2 ;;
	*) echo "unknown argument: $1" >&2; exit 2 ;;
	esac
done
TARGETS=()
case "$ARCH" in
arm64|aarch64) TARGETS=(aarch64-apple-darwin) ;;
intel|x86_64) TARGETS=(x86_64-apple-darwin) ;;
universal) TARGETS=(aarch64-apple-darwin x86_64-apple-darwin) ;;
*) echo "unknown architecture: $ARCH (use arm64, x86_64 or universal)" >&2; exit 2 ;;
esac
# Keep the C driver, the Rust std and Info.plist on the same deployment floor.
export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-14.0}"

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

audit_path() { printf '%s' "$ROOT/../wifi-audit/target/$1/release/wifi-audit"; }
gui_path() { printf '%s' "$ROOT/target/$1/release/wifi-gui"; }
stage_bin() { # destination, path function
	if [ "${#TARGETS[@]}" -gt 1 ]; then
		local slices=()
		local t
		for t in "${TARGETS[@]}"; do slices+=("$("$2" "$t")"); done
		lipo -create "${slices[@]}" -output "$1"
	else
		install -m 755 "$("$2" "${TARGETS[0]}")" "$1"
	fi
}

if [ "$BUILD" = 1 ]; then
	say "Build (${TARGETS[*]})"
	for target in "${TARGETS[@]}"; do
		(cd "$ROOT/../wifi-audit" && cargo build --release --target "$target")
		(cd "$ROOT" && cargo build --release --target "$target")
	done
fi
for target in "${TARGETS[@]}"; do
	for f in "$(gui_path "$target")" "$(audit_path "$target")"; do
		[ -x "$f" ] || { echo "missing $f: build first" >&2; exit 1; }
	done
done

say "Stage WiFiBandit.app $VERSION"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources/Licenses"
# The panel looks for wifi-audit beside its own executable first, so the CLI
# travels inside the bundle. It is the same parser the panel reads.
stage_bin "$APP/Contents/MacOS/WiFiBandit" gui_path
stage_bin "$APP/Contents/MacOS/wifi-audit" audit_path
lipo -info "$APP/Contents/MacOS/WiFiBandit"
install -m 644 "$ROOT/packaging/Info.plist" "$APP/Contents/Info.plist"
plutil -replace CFBundleShortVersionString -string "$VERSION" "$APP/Contents/Info.plist"
plutil -replace CFBundleVersion -string "$VERSION" "$APP/Contents/Info.plist"
install -m 644 "$ROOT/packaging/WiFiBandit.icns" "$APP/Contents/Resources/WiFiBandit.icns"
install -m 644 "$REPO/LICENSE" "$REPO/THIRD-PARTY.md" "$APP/Contents/Resources/Licenses/"
cp -R "$ROOT/../wifi-audit/radio/mt76/LICENSES" "$APP/Contents/Resources/Licenses/firmware-and-driver"
install -m 644 "$ROOT/../wifi-audit/radio/mt76/LICENSE" \
	"$ROOT/../wifi-audit/radio/mt76/ORIGIN.md" "$APP/Contents/Resources/Licenses/firmware-and-driver/"

say "Embed Sparkle $SPARKLE_VERSION"
mkdir -p "$APP/Contents/Frameworks"
# ditto, not cp: the framework's Versions/Current and top-level links are
# symlinks and a sealed bundle keeps them.
ditto "$(sparkle_dir)/Sparkle.framework" "$APP/Contents/Frameworks/Sparkle.framework"

say "Sign (${IDENTITY:-ad hoc})"
# Inside out. Sparkle's helpers are nested code that Hardened Runtime's library
# validation compares against the app's Team ID, so they are signed with the
# same identity; the framework is signed after its helpers and then sealed by
# the app. Their own entitlements and identifiers are kept, as Xcode's
# "Embed & Sign" does.
FRAMEWORKS="$APP/Contents/Frameworks/Sparkle.framework"
sign_nested() {
	if [ -n "$IDENTITY" ]; then
		codesign --force --sign "$IDENTITY" ${KEYCHAIN_ARGS[@]+"${KEYCHAIN_ARGS[@]}"} \
			--options runtime --timestamp \
			--preserve-metadata=entitlements,identifier "$@"
	else
		codesign --force --sign - --preserve-metadata=entitlements,identifier "$@"
	fi
}
sign_nested "$FRAMEWORKS/Versions/B/XPCServices/Downloader.xpc"
sign_nested "$FRAMEWORKS/Versions/B/XPCServices/Installer.xpc"
sign_nested "$FRAMEWORKS/Versions/B/Updater.app"
sign_nested "$FRAMEWORKS/Versions/B/Autoupdate"
sign_nested "$FRAMEWORKS"
# The CLI, then the app that seals both.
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
if [ "$DMG_OUT" = 1 ]; then
	printf '\nNext: upload %s to the v%s release, then run\n' "$NAME.dmg" "$VERSION"
	printf '  rust/wifi-gui/packaging/appcast.sh\n'
	printf 'and publish the appcast it writes with the website.\n'
fi
