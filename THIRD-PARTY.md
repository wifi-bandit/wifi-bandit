# Third-party notices

Paths in this table are relative to [the vendored radio tree](rust/wifi-audit/radio/mt76/).
The original notices and file headers are preserved.

| Component | Terms | Source |
|---|---|---|
| `third_party/mt76/` | The 27 C and header files carry [BSD-3-Clause-Clear](rust/wifi-audit/radio/mt76/LICENSES/BSD-3-Clause-Clear.txt). The separate [upstream project notice](rust/wifi-audit/radio/mt76/LICENSES/mt76.LICENSE) is retained. | [Pinned mt76 revision](rust/wifi-audit/radio/mt76/third_party/mt76/UPSTREAM_COMMIT) |
| `compat/` and `daemon/` | [GPL-3.0-or-later](rust/wifi-audit/radio/mt76/LICENSE). The headers of `compat/mt76.h` and `daemon/hw/mt_dev.c` also specify BSD-3-Clause-Clear with the SPDX operator `AND`. | [mt76x2u-osx at b302363](https://github.com/mt76x2u-osx/mt76x2u-osx/tree/b302363b20700c29d6b17e5b157d65431ba0fdd5) |
| `firmware/mt7662.bin` and `firmware/mt7662_rom_patch.bin` | [Ralink / MediaTek firmware terms](rust/wifi-audit/radio/mt76/LICENSES/LICENCE.ralink_a_mediatek_company_firmware) cover unmodified binaries. | [Pinned linux-firmware revision](rust/wifi-audit/radio/mt76/firmware/UPSTREAM_COMMIT) |

The macOS build embeds driver code and firmware. The panel displays the
notices under **Driver and firmware notices**. Preserve these files alongside
release materials, including the firmware copyright and disclaimer.

The Rust dependencies retain their own licenses. See the [CLI manifest](rust/wifi-audit/Cargo.toml)
and [panel manifest](rust/wifi-gui/Cargo.toml) for direct dependencies.
