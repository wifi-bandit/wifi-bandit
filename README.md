# wifi-pentest

Authorized security test of my own WLAN (`LAB_WIFI_ROUTER`) from a macOS host.
Separate from the app-security tooling in `cybertoolkit` — this is radio work.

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

- **Virtualize → Linux → ARM64** — i.e. the **Apple / Virtualization.framework** backend.
  This is the one with real USB passthrough (`VZUSBPassthroughDeviceConfiguration` +
  `VZUSBController`); UTM 5.0.9 carries the `com.apple.developer.accessory-access.usb`
  and `com.apple.vm.device-access` entitlements. The QEMU backend's CocoaSpice
  `usb-redir` path serializes URBs through a userspace SPICE channel — worse for
  monitor-mode RX bursts, so don't use it here.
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

`--out` defaults to the cwd; point it at `captures/` so nothing credential-shaped lands
somewhere else. The script runs as root, so the output directory is treated as hostile:
`umask 077` (everything 0600), `OUTDIR` vetted component-by-component (a world-writable or
foreign-owned ancestor is refused outright — that is what makes a pre-plant race possible),
a 64-bit random suffix on every leaf name, `O_EXCL` creation via bash noclobber, and
`chown -h` for the handback so a swapped-in symlink never transfers ownership of its
target. Refused saves retain the private temp dir and print the path instead of letting the
`EXIT` trap delete the capture.

Verify it rather than trusting it (no radio needed, run on the host):

```bash
bash bin/test-save-out.sh
```

Ten cases / fourteen assertions: mode 600, unpredictable names, planted-leaf-symlink
canary untouched, symlinked `OUTDIR` refused, writable ancestor refused, missing dir
refused, `%q` round-trip on a path containing a quote, and 0700 temp dirs.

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
