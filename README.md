# WiFiBandit

[wifi-bandit.github.io](https://wifi-bandit.github.io/) · [Developer docs](https://wifi-bandit.github.io/docs.html) · [Download for macOS](https://github.com/wifi-bandit/wifi-bandit/releases/latest/download/WiFiBandit-latest.dmg)

The macOS panel is distributed as a Developer ID-signed, notarized universal disk
image for Apple silicon and Intel (macOS 14 or later). Builds for the CLI and the
panel live in [Releases](https://github.com/wifi-bandit/wifi-bandit/releases); the
complete source is this repository.

A WPA2/WPA3 audit tool for **your own** wireless networks, on macOS or in a Kali VM.
It surveys the air, tells you which attacks actually apply to a given access point, and
only then lets you run one.

It does not try to be an evil-twin/honeypot framework. It answers one question well:
*this network — is it crackable, and by which method?*

## Safety model

Everything here assumes **you are authorized to test the network**. The survey sees your
neighbours; a button must not be able to attack them. Two rules follow from that and are
enforced in code, not in docs:

- Active work is pinned to one BSSID. The station to deauth is written into the frame, so a
  deauth cannot turn into a broadcast that drops every client on the band — including the
  machine running the audit.
- Captures are written owner-only (0600) into a directory that is not writable by anyone
  else. A `.22000` file is a password under attack; a world-writable path lets someone
  plant one or read yours.

A captured PMKID is crackable offline forever, but rotating the PSK invalidates every
capture. Delete them when the engagement ends.

## Build

```sh
cd rust/wifi-audit && cargo build --release      # CLI, macOS + Linux
cd rust/wifi-gui    && cargo run --release       # macOS panel
./rust/wifi-gui/package.sh                       # WiFiBandit.app and a signed DMG in dist/
```

`package.sh` signs with `MACOS_SIGNING_IDENTITY` and notarizes when the
`APPLE_API_*` variables (or a `NOTARY_PROFILE`) are set; see
`rust/wifi-gui/packaging/release.env.example`.

## Updates

The packaged panel updates itself with [Sparkle 2](https://sparkle-project.org).
`package.sh` embeds and re-signs the framework (fetched once, checksum-pinned,
into `dist/sparkle/`); `SUFeedURL` and the EdDSA public key are in
`rust/wifi-gui/packaging/Info.plist`. A `cargo run` build has neither the
framework nor the bundle, so it simply has no updater — Settings says so.

An installed copy trusts only updates signed by the private half of that key,
which lives in the login keychain under the account `wifi-bandit`
(`<sparkle>/bin/generate_keys --account wifi-bandit`; back it up with `-x`).
After uploading a release's DMG, sign the feed and publish it:

```sh
rust/wifi-gui/packaging/appcast.sh   # dist/updates/appcast.xml -> website/appcast.xml
```

The appcast is served from `https://wifi-bandit.github.io/appcast.xml` (the
site repository), so it must be published with the site, and never hand-edited:
re-run `appcast.sh` instead.

`wifi-audit` uses `libc` on all targets, `serde_json` on macOS and `cc` at build
time. `wifi-gui` uses Rust edition 2024 and depends on `wifi-audit` by path.
Each binary has its own `Cargo.lock`. Offline builds require a local cache of
the locked dependencies.

## Use

```sh
export WIFI_AUDIT_COUNTRY=PL      # regulatory code; unset leaves ch 12/13 passive

./target/release/wifi-audit --seconds 25                      # survey both bands
./target/release/wifi-audit --chan 0 --seconds 25 --json      # the contract the GUI reads
echo <client-mac> | ./target/release/wifi-audit --chan 1 --bssid <ap-mac> --auto 2 \
    --out ../captures-native                                  # deauth that client, capture the reconnect
./target/release/wifi-audit survey --seconds 35 [--json]      # macOS built-in passive survey
```

No radio and no root needed to exercise the parser:

```sh
./target/release/wifi-audit --parse-csv survey-01.csv --ssid <ssid>
```

### Backends

The backend is chosen, not requested:

| Backend | When | What it does |
|---|---|---|
| `guest` | Linux, as root, typically the UTM Kali guest | shells out to `airodump`/`hcxdumptool`/`aireplay`/`tshark` |
| `native` | macOS, when Kismet's `uwifi` and its firmware are found | runs the mt76x2u driver on libusb — monitor capture **and** frame injection, no root, no VM |

`WIFI_AUDIT_BACKEND=guest|native` overrides. `UWIFI_BIN` / `UWIFI_FW_DIR` point at a
custom `uwifi` build. There is no flag for any of this: the GUI is the primary caller and
two ways to say one thing is two ways to drift apart.

`--auto 1` on the native backend is a **passive harvest, not a PMKID attack**. An injected
RSNXE/PMKID request is guest-only; a wrong KDE fails silently and looks exactly like a
hardened AP. See [`docs/capture-failure-modes.md`](docs/capture-failure-modes.md).

On macOS 14 or later with an MT7612U, the native backend needs no kext, no SIP change, no
root, no VM and no USB passthrough; the mt76x2u driver and both firmware images are compiled
into the panel. Local cracking uses hashcat from Homebrew (or a remote GPU over SSH). The
side-by-side comparison with a Kali VM or live USB is at
<https://www.salamacchine.it/apps/wifi-bandit/#comparison>.

### Cracking options

The offline crack is hashcat `-m 22000`, and the attack shape is explicit:

```sh
--attack 0                  # dictionary (default)
--wordlist FILE             # first list
--rules FILE                # -r; repeatable
--attack 1 --wordlist FILE --wordlist2 FILE   # combinator
--rule-left RULE --rule-right RULE             # -j / -k
--attack 3 --mask MASK --increment             # mask
```

The panel keeps one shape per SSID. The same flags work on both backends. A curated
wordlist page, grouped by language, with examples of combining lists and mutating them:
<https://www.salamacchine.it/apps/wifi-bandit/#wordlists>.

## The panel (`rust/wifi-gui`)

What the GUI does that the CLI does not:

- **One row per SSID.** A mesh answering a survey with ~10 BSSIDs for 2 SSIDs is grouped;
  the nodes stay individually addressable because a deauth needs one BSSID and one channel.
  Cloaked BSSIDs are deliberately *not* merged — they may have different owners.
- **Live survey on this Mac** with an MT7612U connected. The driver and both firmware
  images are compiled into the executable.
- **Batches run in sequence, visibly**, with a confirmation listing every target by BSSID,
  channel and ESSID before anything is transmitted. "Deauth my networks" only queues access
  points you marked as yours, and only those with an observed station.
- **Native path picker**, defaulting to `~/Library/Application Support/Wi-Fi Audit/Captures`.

## Verify

```sh
cd rust/wifi-audit && cargo test --offline    # 93 pass, 12 ignored (11 recordings, 1 adapter)
cd rust/wifi-gui    && cargo test --offline    # 32 pass
bash bin/test-save-out.sh                      # 17 assertions on the root capture-path gate
```

Do **not** run `cargo test` as root. The ancestry tests create scratch files under
`$HOME` and refuse a root-uid-vs-owner mismatch. Eleven ignored tests depend on
private recordings. The remaining ignored test requires the physical adapter.
The checked-in examples use synthetic network names and addresses. Assertions
that compare these values with the original recordings will no longer match.
Keep recordings and any mapping to real identifiers outside the repository.

## Layout

```
rust/wifi-audit/   CLI + library (paths, survey decoding, native backend)
rust/wifi-gui/     macOS panel (eframe)
rust/guest/        minimal Kali attack-box provisioning
bin/               guest hardware probe + its regression tests
rules/             hashcat rules
docs/              capture failure modes, dated engagement notes
```

`captures/`, `captures-native/`, `wordlists/` and `iso/` are gitignored: captures contain
PMKIDs and EAPOL frames, wordlists and ISOs are downloaded, not authored.

## Licensing

Original WiFiBandit code is licensed under the [GNU General Public License](LICENSE),
version 3 or any later version at your option (`GPL-3.0-or-later`).

Files with their own license notices retain those terms.

The [third-party notices](THIRD-PARTY.md) identify the separate terms for the
driver, compatibility layer and firmware. For ordinary Wi-Fi connectivity on
Apple silicon, see [mt76x2u-osx](https://mt76x2u-osx.github.io/).
