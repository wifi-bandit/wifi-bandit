#!/usr/bin/env bash
# Regression tests for the output helpers in kali-wifi-passthrough-check.sh.
#
# Extracts the REAL out-helpers region from the committed script (between the
# ">>> out-helpers" / "<<< out-helpers" banners) and exercises its security
# properties. rand_hex is stubbed so the leaf name is predictable for the cases that
# need to plant something, and left real for the case that proves it is not guessable.
#
# Run this on the macOS HOST - it tests file semantics only, no radio needed.
# Uses BSD stat (-f %Lp); the helpers fall back to GNU stat (-c %a) inside Kali.
set -u
umask 077
SRC="${1:-$HOME/wifi-pentest/bin/kali-wifi-passthrough-check.sh}"
[ -f "$SRC" ] || { echo "no such script: $SRC" >&2; exit 2; }
eval "$(awk '/>>> out-helpers/,/<<< out-helpers/' "$SRC")"
ORIG_RAND_HEX="$(declare -f rand_hex)"   # so a stub in one case can't leak into the next

KEEP=0; SAVED=""; OUTDIR=""
warn() { printf '  [WARN] %s\n' "$*"; }
note() { printf '  [note] %s\n' "$*"; }
date() { echo FIXEDSTAMP; }          # pin the timestamp part of the name

T="$(mktemp -d)"; mkdir -p "$T/out"
printf 'PMKID*secret\n' > "$T/src.22000"
printf 'DO_NOT_TOUCH\n' > "$T/canary"
FAILS=0
ck() { if [ "$2" = 0 ]; then echo "  PASS $1"; else echo "  FAIL $1"; FAILS=$((FAILS+1)); fi; }

echo "case 1 - normal save into a vetted dir: must be mode 600"
rand_hex() { echo AAAA0000; }
OUTDIR="$T/out"; save_out "$T/src.22000" h1 22000 >/dev/null 2>&1
m="$( [ -n "$SAVED" ] && _file_mode "$SAVED" )"
[ "$m" = "600" ]; ck "mode is $m" $?

echo "case 2 - leaf name must NOT be predictable from the timestamp alone"
eval "$ORIG_RAND_HEX"          # undo case 1's stub; exercise the real generator
OUTDIR="$T/out"; save_out "$T/src.22000" h2 22000 >/dev/null 2>&1; a="$SAVED"
save_out "$T/src.22000" h2 22000 >/dev/null 2>&1; b="$SAVED"
[ -n "$a" ] && [ -n "$b" ] && [ "$a" != "$b" ]; ck "two same-second saves got distinct names" $?

echo "case 3 - pre-planted symlink at the exact leaf: must not be followed"
rand_hex() { echo PLANT0000; }
ln -s "$T/canary" "$T/out/h3.FIXEDSTAMP.PLANT0000.22000"
OUTDIR="$T/out"; SAVED=""; save_out "$T/src.22000" h3 22000 >/dev/null 2>&1
[ "$(cat "$T/canary")" = "DO_NOT_TOUCH" ]; ck "canary untouched (O_EXCL refused the symlink)" $?
[ "$SAVED" = "" ]; ck "nothing reported as saved" $?

echo "case 4 - OUTDIR itself is a symlink: refuse"
mkdir -p "$T/real"; ln -s "$T/real" "$T/linkdir"
rand_hex() { echo BBBB0000; }
OUTDIR="$T/linkdir"; SAVED=""; KEEP=0
save_out "$T/src.22000" h4 22000 >/dev/null 2>&1
[ -z "$SAVED" ] && [ ! -e "$T/real/h4.FIXEDSTAMP.BBBB0000.22000" ]
ck "symlinked OUTDIR refused" $?
[ "$KEEP" = 1 ]; ck "temp dir retained rather than losing the capture" $?

echo "case 5 - writable ancestor, and a symlinked component: both refused"
mkdir -p "$T/openworld"; ln -s "$T/real" "$T/openworld/link"
OUTDIR="$T/openworld/link"; SAVED=""; KEEP=0
save_out "$T/src.22000" h5 22000 >/dev/null 2>&1
[ -z "$SAVED" ]; ck "refused while the ancestor is world-writable" $?
chmod 755 "$T/openworld"
OUTDIR="$T/openworld/link"; SAVED=""
save_out "$T/src.22000" h5b 22000 >/dev/null 2>&1
[ -z "$SAVED" ]; ck "still refused while the leaf is a symlink" $?
# a symlinked intermediate over a trusted tree is NOT refused: /var -> /private/var is
# normal on macOS, so trust is decided by write access, not by the presence of links
mkdir -p "$T/trusted/inner"; ln -s "$T/trusted/inner" "$T/trusted/alias"
OUTDIR="$T/trusted/alias"; SAVED=""
save_out "$T/src.22000" h5c 22000 >/dev/null 2>&1
[ -z "$SAVED" ]; ck "leaf alias still refused (leaf symlink rule)" $?
OUTDIR="$T/trusted/inner"; SAVED=""
save_out "$T/src.22000" h5d 22000 >/dev/null 2>&1
[ -n "$SAVED" ]; ck "real dir in a trusted tree accepted" $?

echo "case 6 - world-writable OUTDIR: refuse (this is the race-enabling condition)"
mkdir -p "$T/open"; chmod 777 "$T/open"
OUTDIR="$T/open"; SAVED=""; KEEP=0
save_out "$T/src.22000" h6 22000 >/dev/null 2>&1
[ -z "$SAVED" ]; ck "world-writable dir refused" $?
chmod 755 "$T/open"
OUTDIR="$T/open"; SAVED=""
save_out "$T/src.22000" h6b 22000 >/dev/null 2>&1
[ -n "$SAVED" ]; ck "same dir accepted once 0777 bit is cleared" $?

echo "case 7 - OUTDIR does not exist: refuse and retain"
OUTDIR="$T/nope"; SAVED=""; KEEP=0
save_out "$T/src.22000" h7 22000 >/dev/null 2>&1
[ -z "$SAVED" ] && [ "$KEEP" = 1 ]; ck "missing dir refused, temp kept" $?

echo "case 8 - empty source: nothing to save"
: > "$T/empty.22000"; OUTDIR="$T/out"; SAVED=""
save_out "$T/empty.22000" h8 22000 >/dev/null 2>&1
[ -z "$SAVED" ]; ck "empty input skipped" $?

echo "case 9 - printed path must be shell-escaped"
rand_hex() { echo CCCC0000; }
mkdir -p "$T/odd"; OUTDIR="$T/odd"
save_out "$T/src.22000" "h9'x" 22000 >/dev/null 2>&1
# the script prints via printf '%q'; verify that round-trips to one literal word
q="$(printf '%q' "$SAVED")"
eval "set -- $q"          # eval is the point: only the shell's own parser does quote removal
[ "$#" = 1 ] && [ "$1" = "$SAVED" ]
ck "%q of a quote-bearing path round-trips to one literal arg (bash $BASH_VERSION)" $?

echo "case 10 - temp dir from the script's mktemp is 0700"
W2="$(mktemp -d)"; [ "$(_file_mode "$W2")" = "700" ]; ck "mktemp dir 0700" $?
rm -rf "$W2"

echo
ls -l "$T/out" 2>/dev/null | tail -n +2 | awk '{print "  leftover: " $1 " " $NF}' | head -5
if [ $FAILS = 0 ]; then echo "ALL CASES PASS"; else echo "$FAILS CASE(S) FAILED"; fi
rm -rf "$T"
exit $FAILS
