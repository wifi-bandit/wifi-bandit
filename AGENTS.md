# AGENTS.md

Wi-Fi audit tool for networks you own: a Rust CLI (`wifi-audit`), a macOS panel
(`wifi-gui`), and the vendored mt76 radio driver both of them build on.

## Verify a change

| What | Command | Baseline |
|---|---|---|
| CLI + lib | `cd rust/wifi-audit && cargo test --offline` | 93 pass, 12 ignored |
| Panel | `cd rust/wifi-gui && cargo test --offline` | 34 pass |
| Root capture gate | `bash bin/test-save-out.sh` (from repo root, on the host) | 17 assertions |

- **Never `cargo test` as root.** The ancestry/ownership tests create scratch under `$HOME`
  and deliberately refuse a root-uid-vs-owner mismatch. That refusal is a test, not a bug.
- Eleven ignored CLI tests use private MT7612U recordings under `/tmp/uwifi-cap/`.
  The twelfth (`check_physical_survey`) opens the real card. If you touch `native.rs`
  decoding, say which fixture you used. Identifier-specific assertions now use
  synthetic data and will differ from the original recordings.
  Keep real network names, device addresses and authentication material out of
  committed examples, tests and commit messages.
- `wifi-audit` uses `libc`, macOS-only `serde_json` and the build dependency `cc`.
  It must build `--offline` with cached dependencies because it is compiled
  inside a minimal Kali guest by `rust/guest/provision-attack-box.sh`. Do not add crates to
  it casually. `wifi-gui` is allowed to be heavier (it is macOS-only, edition 2024).

## Contracts that must stay in sync

- `wifi-gui` depends on `wifi-audit` **by path** and imports `wifi_audit::paths` and
  `wifi_audit::live_survey`; it also `include_str!`s license files out of
  `../wifi-audit/radio/mt76/`. Moving or renaming either crate breaks the panel at compile time.
- The CLI's `--json` survey output is the **only** parser contract — the panel pipes it,
  and `native::tests::json_output_still_matches_what_the_gui_parses` guards it. Changing a
  field name is a breaking change to both binaries.
- Path safety lives in exactly one place (`wifi-audit/src/paths.rs`) because the CLI and the
  panel must agree on where a capture may be created. Do not reimplement it in the GUI.
- The station to deauth arrives on **stdin**, in both backends, and that is what the GUI
  pipes. It is not a flag.
- The update contract is `packaging/Info.plist` (`SUFeedURL`, `SUPublicEDKey`) plus
  `packaging/appcast.sh`, which signs `dist/updates/appcast.xml` with the keychain account
  `wifi-bandit`. Never hand-edit a published appcast, and never change the public key
  without signing a feed with its private half: installed copies would silently stop
  accepting updates. The EdDSA private key is the one secret here.

## Releasing and updates

Only the packaged panel updates itself (Sparkle 2); the CLI and the Kali guest do not.

1. Bump `rust/wifi-gui/Cargo.toml`. `package.sh` stamps `CFBundleVersion` and
   `CFBundleShortVersionString` from it, and Sparkle compares that number, so a release
   without a bump offers nothing.
2. `rust/wifi-gui/package.sh` builds both architectures, embeds Sparkle, signs with
   `MACOS_SIGNING_IDENTITY`, and notarizes when `APPLE_API_*`/`NOTARY_PROFILE` are set
   (`packaging/release.env`, gitignored). The first run downloads the pinned Sparkle
   distribution into `dist/sparkle/` (checksum in `packaging/sparkle.sh`; `SPARKLE_DIR`
   reuses an unpacked one) and later runs work offline.
3. Upload `dist/WiFiBandit-<version>.dmg` and `WiFiBandit-latest.dmg` to the
   `v<version>` GitHub release. The feed's enclosure URL is exactly
   `releases/download/v<version>/WiFiBandit-<version>.dmg`.
4. `rust/wifi-gui/packaging/appcast.sh` signs the feed and writes
   `dist/updates/appcast.xml` plus `website/appcast.xml`. It refuses an unsigned feed and
   one that does not name this version and release tag.
5. Publish `website/appcast.xml` with the site (served at
   `https://wifi-bandit.github.io/appcast.xml`), after step 3 — never before.

- Sparkle is embedded and re-signed **nested code first** (`XPCServices`, `Updater.app`,
  `Autoupdate`), then the framework, then the app. Hardened Runtime's library validation
  compares Team IDs; reordering or signing only the framework breaks the updater at load
  time — the panel falls back to "no updater" and only stderr says why.
- The feed keeps one item per branch point (`--maximum-versions 1`, no deltas).
  `generate_appcast` applies `--download-url-prefix` to every entry it keeps, so old
  entries would point at the newest tag where their DMG does not exist. Sparkle compares
  installed versions against the newest item, which is enough.
- The EdDSA private key lives in the login keychain under account `wifi-bandit`; its
  public half is `SUPublicEDKey`. Back it up once with
  `dist/sparkle/<version>/bin/generate_keys --account wifi-bandit -x <file>` and never
  commit or print it. A lost key needs key rotation, which only works from a notarized,
  stapled DMG.
- `cargo run` has no framework, bundle or `SUFeedURL`, so it has no updater: Settings says
  so and there is no **Check for Updates…** menu item. That is expected, not a bug.
- `updater.rs` tests assert the feed URL and that `SUPublicEDKey` is a 44-character
  base64 Ed25519 key. They are the only guard between a typo and a feed no installed
  copy will accept.

## Radio gotchas (each one cost a debugging session)

- Backend and country are **environment variables, not flags**: `WIFI_AUDIT_BACKEND=guest|native`,
  `WIFI_AUDIT_COUNTRY=PL`, `UWIFI_BIN`, `UWIFI_FW_DIR`. Native is auto-selected on macOS when
  `uwifi` is found.
- `WIFIBANDIT_DEMO=1` reports the card ready and fills the survey with fictional,
  locally-administered networks instead of opening the radio — for screenshots and docs
  without hardware. It changes nothing when unset. See `live_survey::demo_fill`.
- The MT7612U is **single-owner**. `could not claim interface 0: Access denied` is another
  driver holding the card, not permissions — check `pgrep -fl mt76` (stop `mt76wland`; the
  `build/sim/` one does not count) or Kismet's server first.
- `--auto 1` on native is a **passive harvest**, not a PMKID attack. Empty output is expected
  and the tool names which of four causes produced it; read `docs/capture-failure-modes.md`
  before "fixing" a quiet capture.
- `uwifi` writes bad-FCS frames into the pcap, and a bit error decodes into a plausible
  beacon/EAPOL with plausible MACs. `capture` strips them and prints both counts. A join
  count that ignores this describes frames that never existed.
- The receiver is directional: an EAPOL M1 comes *from the AP*, so the missing half of every
  handshake is the half this card may not demodulate at distance. That is physics, not a bug.

## Conventions

- Commit subjects are one descriptive sentence, often scoped (`wifi-audit: ...`,
  `wifi-gui+wifi-audit: ...`). No Conventional Commits prefixes.
- Never commit captures, `.22000` files, wordlists or ISOs — see `.gitignore`. A capture is
  a password under attack.
- Hardening in `main.rs`/`native.rs` is deliberately **frozen** after ten review rounds; the
  residual risks are documented at the top of `main.rs`. Read that before re-litigating.
