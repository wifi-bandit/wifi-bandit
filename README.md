# lab/wifi-pentest

Authorized security test of my own WLAN (`LAB_WIFI_ROUTER`) from a macOS host.
Radio work, kept under `lab/` rather than beside the app-security tooling.

Started as a standalone repo at `~/wifi-pentest`; folded in here on 2026-11-27 with
`git subtree add`, so its four commits are still in `git log`. Only tracked files cross a
subtree boundary, so `iso/` was moved by hand afterwards.

## Target, as measured (not assumed)

Read off the host while `en0` was a client of it:

| Property | Value | Consequence |
| --- | --- | --- |
| Security | **WPA2 Personal** | key is offline-crackable: PMKID + handshake, `hashcat -m 22000` |
| PHY | 802.11ax, 2.4 GHz **channel 1**, 20 MHz | pin the guest to ch 1; also test the 5 GHz BSSID separately |
| Signal / noise | −43 / −75 dBm (~32 dB SNR) | capture should be reliable |
| Country | PL | `iw reg set PL` in the guest or ch 12/13 + part of 5 GHz stay hidden |
| SSID | factory-default-looking | reveals vendor/model → default-cred lists + model advisories |

## Hardware

- **MediaTek MT7612U** — `lsusb` id `0e8d:7612`, found in `ioreg -p IOUSB`.
  Linux driver `mt76x2u`; needs `mediatek/mt7662.bin` + `mt7662_rom_patch.bin`.
  Monitor mode + frame injection, dual-band WiFi 5 (no 6 GHz).
- **No macOS driver exists for it** — all radio work happens in the Kali guest.
- Plug it into a **direct port**, not the Genesys hub it was on (shared with webcam,
  mic, keyboard, T7). Hub bandwidth is a real suspect for dropped RX bursts.
- No ethernet cable run. Fine: work offline during the attack, or USB-tether a phone
  for an uplink that doesn't depend on the WLAN. (`en5` = an uncabled Realtek USB
  gigabit dongle, `en2` = a 100baseTX dock port, both `status: inactive`.)

## Media

`iso/kali-2026.3-installer-arm64.iso` — 4,051,513,344 bytes, SHA-256
`c4a7f9bf3a0ff07c8263fe9e9b0edba0cc3d9b408f1d8f06c066df0afce23072`.
Recomputed 2026-11-27 and matches Kali's official `SHA256SUMS` entry for
`kali-linux-2026.3-installer-arm64.iso` (local file is renamed without `linux-`).
Never committed — `iso/` is gitignored.

## VM

Not created yet. Build it through UTM's **New VM wizard**, not a hand-written bundle:

- **Virtualize → Linux → ARM64**, and **turn ON "Use Apple's Virtualization Framework"**.
  This is the one with real USB passthrough (`VZUSBPassthroughDeviceConfiguration` +
  `VZUSBController`); UTM 5.0.9 carries the `com.apple.developer.accessory-access.usb`
  and `com.apple.vm.device-access` entitlements. The QEMU backend's CocoaSpice
  `usb-redir` path serializes URBs through a userspace SPICE channel — worse for
  monitor-mode RX bursts, so don't use it here.
- Verified in the binary, **not** in the UI: if the USB/device-sharing section is missing
  or greyed out with Apple Virtualization enabled, that is UTM gating the feature to QEMU,
  and the fallback is the QEMU backend. Check that on screen before debugging anything else.
- ~6 GB RAM, 4–6 vCPU, 50–60 GB disk, ISO as boot drive first in order.
- Enable the USB sharing option, then **test the boundary with the (uncabled) Realtek
  ethernet dongle first** — simple driver, no firmware upload, so it separates
  "passthrough broken" from "mt7662 firmware load failed".
- Hand-written legacy bundles work for `Backend: QEMU` (see the CVE lab notes) but the
  `UTMLegacyAppleConfiguration` key layout is uncharted. Don't guess it again.

## Run the guest check first

```bash
sudo ./bin/kali-wifi-passthrough-check.sh --ssid LAB_WIFI_ROUTER --target --out captures
```

`--out` defaults to the cwd; `--out captures` (relative) is fine and is the recommended
form. The script runs as root, so the output directory is canonicalized with `cd && pwd -P`
and *that resolved path* is both what gets vetted and what gets written — never the
caller's spelling. Every component of it must exist, not be a symlink, have readable
permissions (unreadable fails closed), be **owner-writable only** (group-write or
other-write bits are rejected, since group members can pre-plant a path as easily as
"other" can), and be owned by root or by you. Leaf names carry 64 bits of entropy, files are
created with `O_EXCL` via bash noclobber under `umask 077`, and the ownership handback uses
`chown -h` so a swapped-in symlink never transfers ownership of its target. A refused save
retains the private temp dir and prints its path rather than letting the `EXIT` trap delete
the capture.

One caveat that cost a round of review: an earlier version walked the *lexical* path, so a
relative `--out` was expanded to `/captures`, found not to exist, was skipped, and root
wrote + chowned into a directory that had never been checked. `bash bin/test-save-out.sh
/tmp/prev-version.sh` reproduces exactly that failure (5 assertions).

Verify it rather than trusting it (no radio needed, run on the host):

```bash
bash bin/test-save-out.sh
```

Eleven cases / seventeen assertions: mode 600, unpredictable leaf names, a planted-leaf
symlink canary left untouched, relative `--out` inside a world-writable cwd refused,
group-writable ancestor refused, glob-bearing component judged rather than skipped,
symlinked `OUTDIR` resolved and judged on its target, missing dir refused, `%q` round-trip
on a path containing a quote, 0700 temp dirs, and the gate not blocking its own temp dir.

Stages: device crossed → driver bound → firmware present/no load errors → monitor
capability → RX → `aireplay-ng -9` injection → optional 60 s PMKID capture converted
to a `hashcat -m 22000` file. Verdicts:

- **GO** — full attack set.
- **PARTIAL** — capture works, injection doesn't. PMKID, passive handshake capture,
  recon and client inventory still available; substitute the phone for forced reconnects.
- **NO-GO** — radio never usable in the guest.

Install the tooling *before* attacking anything, since deauthing your own AP drops the
guest's uplink:

```bash
apt update && apt install -y aircrack-ng hcxdumptool hcxtools reaver bully \
  bettercap kismet wordlists usbutils wpasupplicant tcpdump hashcat
gunzip -f /usr/share/wordlists/rockyou.txt.gz
```

## Layout

```
bin/        guest + host tooling
captures/   pcaps, .22000 hash files          (gitignored — a capture is a secret)
wordlists/  downloaded lists                   (gitignored)
notes/      findings, dated
```

## Notes on handling

A captured PMKID is crackable offline forever, **but rotating the PSK invalidates every
capture** — the PMKID is derived from the passphrase. Treat pcaps accordingly and delete
them when the engagement ends.

Capture tools will happily soak up the ~12 neighbouring networks visible here. Pin
everything to the target with `--bssid=` and `-w`, and never run the active attacks
(deauth floods, evil twin, rogue AP) against anything but your own BSSID. Self-DoS is
the failure mode to plan around: the host Mac is itself a client of the target.
