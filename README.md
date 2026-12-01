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
- **macOS paths (corrected 2026-11-29 — "no macOS driver exists" was wrong):**
  - `~/devel/mt76-osx-goldengate` is my own rootless port of `mt76` (RX/scan + verified TX,
    **station mode only — no monitor mode**, so it cannot do the audit's capture/deauth).
  - Kismet's `usbwifi` datasource does **monitor-mode capture** on macOS, rootless: verified with
    this exact card (`kismet_cap_usbwifi --list` → `mt76x2-0 (mt76x2u (0e8d:7612))`, 2 444 frames,
    31 devices, target seen). Kismet the server is **passive only** (no inject API); frame TX is
    in the standalone `uwifi inject -r`.
  - **Only one owner per card.** If `mt76wland` is running, Kismet/`uwifi` fail with
    `could not claim interface 0: Access denied` — check `pgrep -fl mt76` before debugging.
  - Monitor-mode **TX is proven on air** (2026-11-29: 4 unicast deauths at −20 dBm on 2.4 GHz, the
    client reauthenticated, and the resulting 4-way converted to a `WPA*02` digest). Kali in UTM is
    the fallback for the *guest-only* attacks and for captures at distance, where the userspace
    driver's downlink reception is the limiting factor — see "Reading a native failure correctly".
- The 2.4 GHz beacon is **`LAB_WIFI_ROUTER_2.4`**, not `LAB_WIFI_ROUTER`; `--ssid LAB_WIFI_ROUTER`
  matches nothing. PMF is **optional, not required** (`wpa_mfp_required=0, supported=1`).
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

## The panel (`rust/wifi-gui`)

`cargo run --release` in `rust/wifi-gui`. What it does that the CLI does not:

- **One row per SSID.** This mesh answers a survey with ~10 BSSIDs for 2 SSIDs, so the list groups
  them: signal from the strongest node, the channels the nodes sit on, clients summed. The nodes stay
  individually addressable inside the group, because a deauth needs one BSSID and one channel. Two
  cloaked (empty-SSID) BSSIDs are deliberately **not** merged into one "hidden network" row — they may
  have different owners.
- **Live survey on this Mac.** Choose **This Mac → Live** with one MT7612U
  (0e8d:7612) connected. Wi-Fi Audit opens interface 0 directly. Its executable includes
  the USB driver and both firmware images. Live listens for beacons across 2.4 and 5 GHz
  and displays the observed signal, advertised channel and last-seen time. **Stop Live**
  releases the interface and keeps the readings on screen. When another process owns the
  device, a banner identifies the owner reported by macOS and clears after release.
  **Scan networks** uses the same embedded driver for the duration selected in Settings.
  From the CLI, run `wifi-audit survey --seconds 35` or add `--json`. Both surfaces show
  the associated-station count advertised in the AP’s BSS Load element when present.
  A missing count means the AP did not supply it. For individual client observations,
  **⋯ → Detailed scan with client observations** uses the existing command-line tools.
- **Batches run in sequence, visibly.** "Harvest every network" queues one passive listen per access
  point. **"Deauth my networks" only queues access points you have marked as yours**, and only those
  with an observed station — with no address the frame would have to be broadcast, which drops every
  client on the band including this Mac. Both show a confirmation listing every target by BSSID,
  channel and ESSID before anything is transmitted, and the queue keeps its per-job state on screen
  while it runs. The survey sees neighbours' networks; a button must not be able to attack them.
- **Paths.** Captures default to `~/Library/Application Support/Wi-Fi Audit/Captures`, created 0700 at
  launch, with a native **Choose folder…** panel. A world-writable directory (e.g. `/tmp`) is refused
  by the tool and that is correct — a `.22000` is a password under attack, and anyone could read or
  plant one there — so the panel offers a picker and a "Default" button instead of only a refusal.

## Native path (no VM, no root) — preferred for capture

```bash
cd rust/wifi-audit && cargo build --release
export WIFI_AUDIT_COUNTRY=PL          # regulatory code; unset leaves ch 12/13 passive

./target/release/wifi-audit --seconds 25                          # survey, both bands, table
./target/release/wifi-audit --chan 0 --seconds 25 --json          # machine-readable (what the GUI uses)
echo 02:00:5e:10:00:a2 | \
  ./target/release/wifi-audit --chan 1 --bssid 02:00:5E:10:00:A1 --auto 2 \
      --out ../captures-native                                    # deauth that client, capture the reconnect
./target/release/wifi-audit --bssid 02:00:5e:10:00:a1 --auto 3 \
    --wordlist ../wordlists/<list>.txt --out ../captures-native    # crack on this Mac's GPU
```

Backend choice is **not a flag**: native is selected automatically on macOS when `uwifi` and its
firmware are found (`WIFI_AUDIT_BACKEND=guest|native` overrides; `UWIFI_BIN`/`UWIFI_FW_DIR` point at
the build). The station to deauth is read from **stdin**, the same contract the guest path already
uses — which is also what the GUI pipes. Needs `hcxpcapngtool`, `tshark`, `hashcat` on PATH.

**`--auto 1` on native is a passive harvest, not a PMKID attack.** It listens on the target's
channel and converts whatever EAPOL occurs naturally; it transmits nothing. An injected
RSNXE/PMKID request is **guest-only**: the injection primitive is verified on this card, that
particular frame is not, and a wrong KDE fails silently — the AP simply never emits a PMKID, which
looks exactly like a hardened network. Its empty result says so explicitly, because in a verdict
tool that distinction is the whole point.

Reading a native failure correctly — four different causes produce "nothing captured":

- **`no frames at all were heard on channel N`** → the radio opened fine and the channel was empty.
  uwifi creates the pcap *lazily on the first frame*, so a missing file is not an error. This is not
  a broken adapter and **not a blocked country code**: ch124 captures under `PL`/`US`/`DE`/`GB`/`AU`
  alike, so don't chase `-C` when a capture comes up empty.
- **`adapter unavailable` / `Access denied`** → see the contention note below.
- **A deauth that worked but produced no hash** → the client left and reassociated somewhere the
  follow-up listen could not see. `classify_empty` distinguishes *still associated* (frames had no
  effect — a real finding) from *roamed to a BSS we can hear* (re-run `--bssid <that>`) from
  *client unheard* and *target gone*. On this mesh the client moves bands within minutes.
- **Counts that were never real.** `uwifi` writes frames it has already flagged **bad FCS** into the
  pcap, and a bit error in an 802.11 header decodes into a plausible beacon, auth or EAPOL with
  plausible MACs. Measured on 2026-11-30: 584 of 4 796 frames in a 60 s window were flagged, and
  **every** auth, (re)association and EAPOL frame in that file was one of them — with the flags
  removed the capture contained none. `capture` and `inject_record` now strip them in place and print
  both numbers (`N flagged corrupt, N removed`), so a join count describes frames that existed.

The receiver is directional, and this is the reason a harvest comes up empty more often than any
network property: on a 25 s window locked to the channel this Mac is associated to (ch124, 802.11ax,
160 MHz) the card decoded **142 data frames from the client and 1 addressed to it**, while 60 ping
replies prove the downlink was there. An **EAPOL M1 comes from the AP**, so the missing half of every
handshake is the half this card does not demodulate at distance — it worked on 2026-11-29 at −20 dBm
on 2.4 GHz, where the AP's own downlink sits at legacy OFDM rates.

If a native job reports `could not claim interface 0: Access denied`, that is **not** a permissions
problem: another userspace driver owns the single-occupancy card. `pgrep -fl mt76` and stop the
real-radio `mt76wland` (the `build/sim/` one does not count) or the Kismet server first. The tool
checks this itself and names the holder.

## Run the guest check first

```bash
sudo ./bin/kali-wifi-passthrough-check.sh --ssid LAB_WIFI_ROUTER_2.4 --target --out captures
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

## Tooling

`rust/wifi-audit` is the live tool. Built **on the guest** (Kali arm64, apt rustc), no
crates, ~720 KB:

```bash
cd ~/wifi-audit && cargo build --release --offline
sudo ~/wifi-audit/target/release/wifi-audit --bssid 02:00:5E:10:00:A1 --out /home/kali/captures
```

Recon → feasibility verdict table with reasons → menu of only the viable attacks. It also
detects WPA3 **SAE / transition mode** (three-state AKM, tshark RSN-IE cross-check with
single-frame + OUI + fail-open guards). `cargo test --offline` (run as the normal user,
**not** sudo — the ancestry tests build scratch under `$HOME` and correctly refuse a
root-vs-owner uid mismatch) covers the parser, argv construction, hash scoping, output
gating, AKM classification, and the JSON serializer.

- `--json` emits the survey as JSON and exits — the contract the Mac GUI (`rust/wifi-gui`)
  reads, so there is exactly one parser. Works with `--parse-csv` (no radio, no root).
- `--parse-csv FILE` resolves a target from a saved survey offline, which is what makes the
  parser testable at all.

`bin/wifi-audit-menu.sh` was **deleted**: it was a superseded second copy of the scoping
logic (a comma-in-SSID parser differential the Rust tool already fixed) — keeping two
parsers is what produced its last bug, so the single Rust implementation is now the only
one. `bin/kali-wifi-passthrough-check.sh` remains the hardware/passthrough probe; its
SSID matcher now reconstructs via ID-length to stay parser-identical.

## Findings (2026-11-27)

| | |
|---|---|
| Gateway | **Orange FunBox 6** (Poland), Broadcom radio — cert `O=Orange, CN=984265-Funbox6-N7211096Y009223`, issuer "Orange Devices Generic40 CA", valid 2021→2036 |
| On-air SSID | `LAB_WIFI_ROUTER_2.4` (not `LAB_WIFI_ROUTER`), ch 1, WPA2 / CCMP / **PSK**, −33 dBm, 3 clients seen |
| WPS | **not advertised** → PIN brute and Pixie Dust unavailable. Good. |
| PMF | **capable, not required** (RSN cap `0x008c`). Unauthenticated deauth works in general, but any client that negotiated PMF will silently ignore it |
| Handshakes | 3 captured with **no deauth** (hcxdumptool rogue M1 + client E2) |
| PMKID | not obtained; digests were M12E2, not PMKID |
| Key strength | rockyou (14.3M) exhausted in **1m46s at 90,592 H/s** on the M5 with **0 hits** → the PSK is not a dictionary word |
| Gateway surface | 53, 80, 443, **445 open**; admin answers `200` over **plain HTTP** on the LAN; SMB is **SMBv1 / NT LM 0.12** |
| Virtualization cost | ~10% of RX frames dropped by the kernel (`1478/14955`) — usable, not ideal |
| Second AP | `LAB_WIFI_2.4` on ch 9, Ralink OUI — **not yours**; a neighbour. Also a hidden-SSID Ralink AP on ch 9 |

Highest-value remaining work, in order: SMBv1 on the gateway, admin panel over HTTP,
client isolation between LAN devices, and whether the panel is reachable from the WAN.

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
