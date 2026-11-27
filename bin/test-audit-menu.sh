#!/usr/bin/env bash
# Offline tests for wifi-audit-menu.sh target resolution, using --parse-csv against
# synthetic airodump CSVs. No radio, no root, no network: the point is to prove the
# resolver cannot be talked into the wrong access point.
#
# Run on the host or in the guest:  bash bin/test-audit-menu.sh
set -u
SELF="$(cd -- "$(dirname "$0")" && pwd -P)"
MENU="$SELF/wifi-audit-menu.sh"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
FAILS=0
ck() { if [ "$2" = 0 ]; then echo "  PASS $1"; else echo "  FAIL $1"; FAILS=$((FAILS+1)); fi; }

# airodump-ng CSV: ESSID is column 14, padded with one leading space and trailing fill
cat > "$T/one.csv" <<'CSV'
BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key
02:00:5E:10:00:A1, 2026-11-27 14:08:43, 2026-11-27 14:09:04,  1, 195, WPA2, CCMP, PSK, -36,        8,       11, 0.  0.  0.  0,  19, LAB_WIFI_ROUTER_2.4,
02:00:5E:10:00:A8, 2026-11-27 14:08:47, 2026-11-27 14:09:07,  9, 130, WPA2, CCMP, PSK, -61,        3,        0, 0.  0.  0.  0,  12, LAB_WIFI_2.4,

Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs
02:00:5e:20:00:d1, 2026-11-27 14:08:47, 2026-11-27 14:09:07, -50,        3, 02:00:5E:10:00:A1,
CSV
# same, plus a second BSSID advertising the identical ESSID (mesh node / second radio)
{ head -3 "$T/one.csv"
  printf 'AA:BB:CC:DD:EE:FF, 2026-11-27 14:08:50, 2026-11-27 14:09:07,  6, 130, WPA2, CCMP, PSK, -70,        3,        0, 0.  0.  0.  0,  19, LAB_WIFI_ROUTER_2.4,\n'
  tail -n +4 "$T/one.csv"
} > "$T/dup.csv"

echo "case 1 - exact ESSID resolves to the right BSSID"
out="$("$MENU" --parse-csv "$T/one.csv" --ssid LAB_WIFI_ROUTER_2.4 2>&1)"; rc=$?
[ $rc = 0 ] && printf '%s' "$out" | grep -q "02:00:5E:10:00:A1"; ck "resolved to 02:00:5E:10:00:A1 (rc=$rc)" $?

echo "case 2 - a neighbour's SSID PREFIX must not match"
out="$("$MENU" --parse-csv "$T/one.csv" --ssid LAB_WIFI 2>&1)"; rc=$?
[ $rc = 1 ] && printf '%s' "$out" | grep -q "NO EXACT MATCH"; ck "substring 'LAB_WIFI' refused (rc=$rc)" $?

echo "case 3 - a prefix of the real name must not match either"
out="$("$MENU" --parse-csv "$T/one.csv" --ssid LAB_WIFI_ROUTER 2>&1)"; rc=$?
[ $rc = 1 ]; ck "'LAB_WIFI_ROUTER' (no _2.4) refused (rc=$rc)" $?

echo "case 4 - identical ESSID on two BSSIDs is AMBIGUOUS, never first-match"
out="$("$MENU" --parse-csv "$T/dup.csv" --ssid LAB_WIFI_ROUTER_2.4 2>&1)"; rc=$?
[ $rc = 1 ] && printf '%s' "$out" | grep -q "AMBIGUOUS" \
  && printf '%s' "$out" | grep -q "AA:BB:CC:DD:EE:FF" \
  && printf '%s' "$out" | grep -q "02:00:5E:10:00:A1"; ck "both BSSIDs listed, exit 1 (rc=$rc)" $?

echo "case 5 - --bssid shape is validated before anything else"
"$MENU" --parse-csv "$T/one.csv" --bssid "zz:00:5E:10:00:A1" >/dev/null 2>&1; [ $? = 2 ]; ck "malformed MAC rejected (exit 2)" $?
"$MENU" --parse-csv "$T/one.csv" --bssid "02005e1000a1" >/dev/null 2>&1; [ $? = 0 ]; ck "12-hex form accepted and normalised" $?

echo "case 6 - --parse-csv needs no root and touches no radio"
[ "$(id -u)" != 0 ]; ck "ran unprivileged (uid $(id -u))" $?

echo
if [ $FAILS = 0 ]; then echo "ALL CASES PASS"; else echo "$FAILS CASE(S) FAILED"; fi
exit $FAILS
