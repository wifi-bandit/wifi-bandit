# SPDX-License-Identifier: GPL-3.0-or-later
# Sparkle 2, for the panel's updater. Sourced by package.sh and appcast.sh,
# which must define `die` before using it.
#
# The framework is not committed. The first packaging run downloads the pinned
# distribution into dist/sparkle/ (SHA-256 checked) and unpacks it there; after
# that packaging works offline. SPARKLE_DIR can point at an already unpacked
# distribution (the directory that holds bin/ and Sparkle.framework/) instead.
#
# Callers define `die`; the fallback keeps this file testable alone.
command -v die >/dev/null 2>&1 || die() { printf '%s\n' "$*" >&2; exit 1; }
SPARKLE_VERSION="${SPARKLE_VERSION:-2.11.1}"
SPARKLE_SHA256="${SPARKLE_SHA256:-d1ab0b72bb04127d1bc3c530a65521a69399149c772d18937e4b5a18a73ade98}"
# The login-keychain account holding the EdDSA private key
# (bin/generate_keys --account wifi-bandit). generate_appcast signs with it.
SPARKLE_ACCOUNT="${SPARKLE_ACCOUNT:-wifi-bandit}"

sparkle_dir() {
	if [ -n "${SPARKLE_DIR:-}" ]; then
		[ -x "$SPARKLE_DIR/bin/generate_appcast" ] ||
			{ die "SPARKLE_DIR=$SPARKLE_DIR has no bin/generate_appcast"; }
		printf '%s\n' "$SPARKLE_DIR"
		return
	fi
	local cache="$DIST/sparkle/$SPARKLE_VERSION"
	if [ ! -x "$cache/bin/generate_appcast" ]; then
		mkdir -p "$DIST/sparkle"
		local archive="$DIST/sparkle/Sparkle-$SPARKLE_VERSION.tar.xz"
		if [ ! -f "$archive" ]; then
			# stderr: sparkle_dir's stdout is the path callers capture.
			printf '\n== Fetch Sparkle %s\n' "$SPARKLE_VERSION" >&2
			curl -fsSL --retry 3 -o "$archive.part" \
				"https://github.com/sparkle-project/Sparkle/releases/download/$SPARKLE_VERSION/Sparkle-$SPARKLE_VERSION.tar.xz"
			mv "$archive.part" "$archive"
		fi
		[ "$(shasum -a 256 "$archive" | awk '{print $1}')" = "$SPARKLE_SHA256" ] ||
			die "Sparkle-$SPARKLE_VERSION.tar.xz does not match the pinned SHA-256"
		rm -rf "$cache" "$cache.unpack"
		mkdir -p "$cache.unpack"
		tar -xf "$archive" -C "$cache.unpack"
		mv "$cache.unpack" "$cache"
	fi
	printf '%s\n' "$cache"
}
