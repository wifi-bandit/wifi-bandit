#!/bin/bash
# Guided screenshot helper for the WiFiBandit website gallery.
# - Launches the panel with a username-free HOME (no /Users/<name> in any path).
# - Seeds a fictional capture so the Captures tab is not empty.
# - Walks you through the four shots and saves them into website/assets/screens/.
#
# Your only job per shot: click the named tab in the app, press Return here,
# then click the app window when the cursor turns into a camera.
set -u
umask 077   # the throwaway HOME below is private to this user

REPO="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$REPO/rust/wifi-gui/target/release/wifi-gui"
OUT="$REPO/website/assets/screens"
# A fresh, unpredictable private dir each run — never a fixed /tmp path that another
# user could pre-create or point a symlink through.
SHOTHOME="$(mktemp -d "${TMPDIR:-/tmp}/WiFiBandit-shots.XXXXXXXX")" || exit 1
CAPS="$SHOTHOME/Library/Application Support/Wi-Fi Audit/Captures"

[ -x "$BIN" ] || { echo "Panel binary not found: $BIN"; echo "Build it: (cd $REPO/rust/wifi-gui && cargo build --release)"; exit 1; }
mkdir -p "$OUT" "$CAPS" "$SHOTHOME/bin" "$SHOTHOME/wordlists"

# A fabricated .22000 (fictional MACs/ESSIDs, not a real handshake) so Captures lists something.
HASH="$CAPS/hash.20261127T163000Z.wifi-audit.22000"
cat > "$HASH" <<'EOF'
WPA*02*0123456789abcdef0123456789abcdef*020000000001*0200000000a1*526f6f66746f70*1a2b3c4d5e6f70819200aabbccddeeff00112233445566778899aabbccddeeff*0103007502010a00000000000000000001*00
WPA*02*fedcba9876543210fedcba9876543210*020000000002*0200000000b2*526f6f66746f70*00112233445566778899aabbccddeeff1a2b3c4d5e6f7081920aabbccddeeff00*0103007502010a00000000000000000002*00
WPA*02*0a1b2c3d4e5f60718293a4b5c6d7e8f90*020000000003*0200000000c3*47617264656e*99aabbccddeeff00112233445566778899aabbccddeeff001a2b3c4d5e6f7081*0103007502010a00000000000000000003*00
WPA*02*112233445566778899aabbccddeeff00*020000000004*0200000000d4*47617261676500*445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233*0103007502010a00000000000000000004*00
EOF

# Neutral tool/wordlist paths so Settings > Advanced shows no /Users/<name>.
NEUTRAL_BIN="$SHOTHOME/bin/wifi-audit";      : > "$NEUTRAL_BIN"; chmod +x "$NEUTRAL_BIN"
NEUTRAL_WL="$SHOTHOME/wordlists/rockyou.txt"; : > "$NEUTRAL_WL"

echo "Launching WiFiBandit (clean environment, demo data)..."
HOME="$SHOTHOME" WIFIBANDIT_DEMO=1 WIFI_AUDIT_BIN="$NEUTRAL_BIN" WIFI_AUDIT_WORDLIST="$NEUTRAL_WL" "$BIN" >/dev/null 2>&1 &
APP_PID=$!
sleep 2
echo "App PID $APP_PID. Keep it open until all four shots are done."
echo

shoot() {   # $1 = filename, $2 = which tab, $3 = note
  echo "----------------------------------------------------------------"
  echo "SHOT: $1"
  echo "  1) In WiFiBandit, click the '$2' tab.  $3"
  echo "  2) Press Return here."
  printf "  Ready? "
  read _
  echo "  Now click the WiFiBandit window to capture it..."
  screencapture -o -w "$OUT/$1"
  if [ -f "$OUT/$1" ]; then echo "  saved -> website/assets/screens/$1"; else echo "  (nothing saved - re-run this shot)"; fi
  echo
}

shoot "survey.png"   "Network survey" "(click 'Scan networks', wait ~1s for the fictional list to appear)"
shoot "tools.png"    "Tools"          ""
shoot "captures.png" "Tools > Captures" "(click Tools, then the Captures 'Open' button)"
shoot "settings.png" "Settings"       "(the General sub-tab is cleanest - no file paths)"

echo "Done. Review the four files in $OUT"
echo "Close the app when ready, then remove the throwaway HOME:  rm -rf \"$SHOTHOME\""
