# Third-party code

`rust/wifi-audit/radio/mt76` is vendored, not written here. Both trees keep their
original license texts; do not relicense them.

| Path | What | License | Origin |
|---|---|---|---|
| `radio/mt76/third_party/mt76` | Linux `mt76` driver sources | GPL-2.0 | see `UPSTREAM_COMMIT` there |
| `radio/mt76/firmware` | `mt7662.bin`, `mt7662_rom_patch.bin` | redistributable, non-free | `UPSTREAM_COMMIT` there |
| `radio/mt76/compat`, `daemon`, `LICENSE` | macOS USB transport, hw init, compat headers | GPL-3.0 | [mt76-osx @ b302363](https://github.com/mt76-osx/mt76-osx/tree/b302363b20700c29d6b17e5b157d65431ba0fdd5) |

`build.rs` compiles this C tree into `wifi-audit` on macOS targets, so any distributed
binary carries these obligations. `wifi-gui` embeds the license texts to show them on
screen (`local_usb.rs` via `include_str!`).

The rest of the workspace: `libc`, `serde`, `eframe`/`egui`, `rfd`, `objc2*`,
`raw-window-handle`, `tempfile`, `cc` — all permissive; see each `Cargo.toml`.
