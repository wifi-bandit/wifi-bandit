#!/usr/bin/env bash
# Regression tests for the output helpers in kali-wifi-passthrough-check.sh.
#
# Extracts the REAL out-helpers region from the committed script (between the
# ">>> out-helpers" / "<<< out-helpers" banners) and exercises its security properties.
# rand_hex is stubbed where a case needs to plant a predictable leaf name, and restored
# via ORIG_RAND_HEX where a case must exercise the real generator.
#
# Cases 4, 5 and 7 FAIL against commit 90ac95b (verified with:  bash bin/test-save-out.sh
# /tmp/prev-version.sh). Case 4 is the important one: a relative OUTDIR - exactly what the
# README recommends, `--out captures` - made the ancestor walk inspect "/captures", find no
# such directory, skip it, and vet NOTHING before root wrote and chowned into it.
#
# Run on the macOS HOST - file semantics only, no radio needed.
# Uses BSD stat (-f %Lp); the helpers fall back to GNU stat (-c %a) inside Kali.
set -u
umask 077
# Default: the sibling script. Override with an explicit path to test another version -
# e.g. `bash bin/test-save-out.sh /tmp/prev-version.sh` to confirm a case really discriminates.
SRC="${1:-$(dirname "$0")/kali-wifi-passthrough-check.sh}"
[ -f "$SRC" ] || { echo "no such script: $SRC" >&2; exit 2; }
eval "$(awk '/>>> out-helpers/,/<<< out-helpers/' "$SRC")"
ORIG_RAND_HEX="$(declare -f rand_hex)"
ORIG_PWD="$PWD"

KEEP=0; SAVED=""; OUTDIR=""; OUTDIR_RESOLVED=""
warn() { printf '  [WARN] %s\n' "$*"; }
note() { printf '  [note] %s\n' "$*"; }
date() { echo FIXEDSTAMP; }          # pin the timestamp half of the name

T="$(mktemp -d)"
# pwd -P is what check_outdir produces; on macOS $T starts with /var, which is itself a
# symlink to /private/var, so comparisons must be against the resolved form.
T_REAL="$(cd "$T" && pwd -P)"
mkdir -p "$T/out"
printf 'PMKID*secret\n' > "$T/src.22000"
printf 'DO_NOT_TOUCH\n' > "$T/canary"
FAILS=0
ck() { if [ "$2" = 0 ]; then echo "  PASS $1"; else echo "  FAIL $1"; FAILS=$((FAILS+1)); fi; }
go() { OUTDIR="$1"; SAVED=""; KEEP=0; save_out "$T/src.22000" "$2" 22000 >/dev/null 2>&1; }

echo "case 1 - normal save into a vetted dir: must be mode 600"
rand_hex() { echo AAAA0000; }
go "$T/out" h1
[ -n "$SAVED" ] && [ "$(_file_mode "$SAVED")" = "600" ]; ck "written, mode $(_file_mode "$SAVED" 2>/dev/null)" $?

echo "case 2 - leaf name must NOT be predictable from the timestamp alone"
eval "$ORIG_RAND_HEX"
go "$T/out" h2; a="$SAVED"
go "$T/out" h2; b="$SAVED"
[ -n "$a" ] && [ -n "$b" ] && [ "$a" != "$b" ]; ck "two same-second saves got distinct names" $?

echo "case 3 - pre-planted symlink at the exact leaf: must not be followed"
rand_hex() { echo PLANT0000; }
ln -s "$T/canary" "$T/out/h3.FIXEDSTAMP.PLANT0000.22000"
go "$T/out" h3
[ "$(cat "$T/canary")" = "DO_NOT_TOUCH" ]; ck "canary untouched (O_EXCL refused the symlink)" $?
[ -z "$SAVED" ]; ck "nothing reported as saved" $?

echo "case 4 - RELATIVE OUTDIR inside a world-writable CWD: must refuse  [regression]"
rand_hex() { echo RRRR0000; }
mkdir -p "$T/ww/captures"; chmod 777 "$T/ww"
cd "$T/ww" || { echo "  FAIL cannot enter test dir"; FAILS=$((FAILS+1)); }
go "captures" h4
[ -z "$SAVED" ]; ck "relative path no longer skips the vetting" $?
[ "$KEEP" = 1 ]; ck "capture retained instead of written into the hostile dir" $?
cd "$ORIG_PWD"

echo "case 5 - GROUP-writable ancestor: must refuse, not just other-writable  [regression]"
mkdir -p "$T/gw/sub"; chmod 775 "$T/gw"
go "$T/gw/sub" h5
[ -z "$SAVED" ]; ck "mode 775 ancestor refused" $?
chmod 755 "$T/gw"
go "$T/gw/sub" h5b
[ -n "$SAVED" ]; ck "accepted once the group-write bit is cleared" $?

# NOTE: this one PASSES against the pre-fix version too. There the split produced a single
# merged field still containing the bad component, so it got vetted by luck, not design.
# Kept as a property guard on `set -f`, not advertised as a discriminator.
echo "case 6 - component containing a glob char must not expand against the CWD  [property]"
mkdir -p "$T/glob/w*ild" "$T/glob/w1ild"
chmod 777 "$T/glob/w*ild"; chmod 755 "$T/glob/w1ild"
cd "$T/glob" || true
go "$T/glob/w*ild" h6
[ -z "$SAVED" ]; ck "judged the real dir (777 -> refused) rather than the glob match (755)" $?
cd "$ORIG_PWD"

echo "case 7 - symlinked OUTDIR is resolved, and the TARGET is what gets judged"
mkdir -p "$T/trustme"; ln -s "$T/trustme" "$T/asym"
go "$T/asym" h7
[ -n "$SAVED" ]; ck "symlink to a trusted dir accepted" $?
case "$SAVED" in
  "$T_REAL/trustme/"*) ck "written under the RESOLVED path ($T_REAL/...), not /var or the symlink" 0 ;;
  *) ck "written under the RESOLVED path, got: $SAVED" 1 ;;
esac
mkdir -p "$T/bad/evil"; chmod 777 "$T/bad/evil"; ln -s "$T/bad/evil" "$T/asym2"
go "$T/asym2" h8
[ -z "$SAVED" ]; ck "symlink to an untrusted dir refused" $?

echo "case 9 - OUTDIR does not exist: refuse and retain"
go "$T/nope" h9
[ -z "$SAVED" ] && [ "$KEEP" = 1 ]; ck "missing dir refused, temp kept" $?

echo "case 10 - empty source: nothing to save"
: > "$T/empty.22000"
# call save_out directly: go() always passes the non-empty $T/src.22000
OUTDIR="$T/out"; SAVED=""; KEEP=0
save_out "$T/empty.22000" h10 22000 >/dev/null 2>&1
[ -z "$SAVED" ] && [ ! -e "$T/out/h10.FIXEDSTAMP.RRRR0000.22000" ]; ck "empty input skipped" $?

echo "case 11 - printed path must be shell-escaped"
rand_hex() { echo CCCC0000; }
mkdir -p "$T/odd"
go "$T/odd" "h11'x"
q="$(printf '%q' "$SAVED")"
eval "set -- $q"          # eval is the point: only the shell's own parser does quote removal
[ "$#" = 1 ] && [ "$1" = "$SAVED" ]
ck "%q of a quote-bearing path round-trips to one literal arg (bash $BASH_VERSION)" $?

echo "case 12 - the script's temp dir is 0700 and passes its own gate"
W2="$(mktemp -d)"; [ "$(_file_mode "$W2")" = "700" ]; ck "mktemp dir 0700" $?
go "$W2" h12
[ -n "$SAVED" ]; ck "mktemp dir accepted by check_outdir (gate is not self-blocking)" $?
rm -rf "$W2"

echo
echo "  artifacts written under $T:"
find "$T" -type f -name '*22000' -not -name 'src*' -not -name 'empty*' 2>/dev/null | sed 's|^|    |' | head -8
if [ $FAILS = 0 ]; then echo "ALL CASES PASS"; else echo "$FAILS CASE(S) FAILED"; fi
rm -rf "$T"
exit $FAILS
