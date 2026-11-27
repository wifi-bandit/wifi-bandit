#!/usr/bin/env bash
# Extracts the REAL save_out() from the committed script and exercises its security
# properties deterministically (date is stubbed so the output name is predictable).
#
# Run this on the macOS HOST - it tests file semantics only, no radio needed.
# Uses BSD stat (-f %Lp); on Linux/GNU use `stat -c %a`.
set -u
umask 077
SRC="$HOME/wifi-pentest/bin/kali-wifi-passthrough-check.sh"
eval "$(awk '/^save_out\(\) \{/,/^\}/' "$SRC")"

KEEP=0; SAVED=""
warn() { printf '  [WARN] %s\n' "$*"; }
note() { printf '  [note] %s\n' "$*"; }
date() { echo FIXEDSTAMP; }          # pin the name -> hash.FIXEDSTAMP.22000

T="$(mktemp -d)"; mkdir -p "$T/out"
printf 'PMKID*secret\n' > "$T/src.22000"
printf 'DO_NOT_TOUCH\n' > "$T/canary"
FAILS=0

echo "case 1 - normal save: must be mode 600 and owner-only"
OUTDIR="$T/out"
save_out "$T/src.22000" h1 22000
if [ -f "$SAVED" ]; then
  m="$(stat -f %Lp "$SAVED")"
  [ "$m" = "600" ] && echo "  PASS mode $m" || { echo "  FAIL mode $m (want 600)"; FAILS=1; }
else
  echo "  FAIL nothing written"; FAILS=1
fi

echo "case 2 - symlink planted at the target path: must not be followed"
ln -s "$T/canary" "$T/out/h2.FIXEDSTAMP.22000"
OUTDIR="$T/out"
save_out "$T/src.22000" h2 22000
if [ "$(cat "$T/canary")" = "DO_NOT_TOUCH" ]; then
  echo "  PASS canary untouched"
else
  echo "  FAIL symlink was followed, canary now: $(cat "$T/canary")"; FAILS=1
fi
[ "$KEEP" = 1 ] && echo "  PASS temp dir retained (KEEP=1) instead of losing the capture"

echo "case 3 - existing regular file at target: must not clobber"
printf 'pre-existing\n' > "$T/out/h3.FIXEDSTAMP.22000"
save_out "$T/src.22000" h3 22000
[ "$(cat "$T/out/h3.FIXEDSTAMP.22000")" = "pre-existing" ] \
  && echo "  PASS pre-existing file intact" || { echo "  FAIL clobbered"; FAILS=1; }

echo "case 4 - OUTDIR is not a directory: must refuse and retain"
OUTDIR="$T/does-not-exist"
save_out "$T/src.22000" h4 22000
[ -z "$SAVED" ] && echo "  PASS refused, SAVED empty" || { echo "  FAIL wrote anyway"; FAILS=1; }

echo "case 5 - empty source: nothing to save"
: > "$T/empty.22000"; OUTDIR="$T/out"
save_out "$T/empty.22000" h5 22000
[ -z "$SAVED" ] && echo "  PASS skipped" || { echo "  FAIL"; FAILS=1; }

echo "case 6 - umask inherited by temp dir must be 0700"
W2="$(mktemp -d)"; m="$(stat -f %Lp "$W2")"
[ "$m" = "700" ] && echo "  PASS mktemp dir mode $m" || { echo "  FAIL dir mode $m"; FAILS=1; }
rm -rf "$W2"

echo
[ $FAILS = 0 ] && echo "ALL CASES PASS" || echo "SOME CASES FAILED"
rm -rf "$T"
exit $FAILS
