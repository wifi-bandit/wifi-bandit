#!/usr/bin/env bash
# Provision a MINIMAL Kali WPA-PSK attack box that supports MANY USB WiFi cards.
# Base: kali-linux-core (no desktop, no tool meta-bloat). Layer only the pipeline
# wifi-audit shells out to: scan -> unicast deauth -> PMKID/handshake capture ->
# .22000, plus the firmware families so any passed-through adapter binds.
# Run as root inside a fresh "core" Kali (arm64 in UTM, see guest/README.md).
#
#   ./provision-attack-box.sh            # in-tree cards (AR9271, RT3070/5370, MT7601/7612, RTL8187)
#   ./provision-attack-box.sh --broad    # + out-of-tree Realtek AC via DKMS (8812AU/8821AU)
#
# Design facts, MEASURED on the guest (kernel 7.1.5+kali-arm64), not assumed:
#   * The mainstream pentest chipsets are already IN the stock kernel as modules:
#       ath9k_htc (AR9271), rt2800usb/rt73usb (RT3070/5370), mt76x0u/mt76x2u
#       (MT7601U/7612U), rtl8187 (RTL8187L), rtw88_usb. No Kali-specific injection
#       patch is needed - mac80211 monitor/injection is mainline. So "many cards"
#       costs FIRMWARE packages, not drivers.
#   * The cheap AC dongles are OUT of tree (DKMS): rtl88xxau (8812/8821AU). Pull them
#       only with --broad, since DKMS + kernel headers is exactly the weight we are
#       trying to avoid, and one of them fails on current kernels (see note).
#   * Firmware is non-free but redistributable (Section: non-free-firmware). Fine for a
#       personal image; do not call the box "GPL".
set -euo pipefail
if [ "$(id -u)" -ne 0 ]; then echo "run as root" >&2; exit 1; fi

BROAD=0
[ "${1:-}" = "--broad" ] && BROAD=1
APT_GET="apt-get -y --no-install-recommends"

# ---- stage 1: the tools the attack needs (this is the whole reason for the box) ----
TOOLS=(
  iw wireless-tools rfkill
  aircrack-ng                 # airmon-ng, airodump-ng, aireplay-ng, aircrack-ng
  hcxdumptool hcxtools        # PMKID capture + convert to hashcat -m 22000
  tshark                      # RSN IE decode for SAE / transition / PMF verdicts
  iproute2 wpasupplicant usbutils procps curl ca-certificates
  rustc cargo                 # build wifi-audit inside the guest (offline)
)

# ---- stage 2: firmware families = the "as many cards as possible" knob ----
# Each package covers a vendor's chips; a passed-through adapter needs its blob.
FIRMWARE=(
  firmware-mediatek           # MediaTek + Ralink (mt7601/7612/7662, RT3070/5370, ...)
  firmware-atheros            # AR9271 (ath9k_htc), ath9k/ath10k
  firmware-realtek            # RTL8187 + rtw88 USB
  firmware-brcm80211          # Broadcom/Cypress (mostly PCIe, cheap to keep)
  firmware-misc-nonfree       # everything else the kernel may request_firmware()
)

echo "==> apt update"
$APT_GET update
echo "==> tools (${#TOOLS[@]} pkgs, recommends OFF)"
DEBIAN_FRONTEND=noninteractive $APT_GET install "${TOOLS[@]}"
echo "==> firmware (${#FIRMWARE[@]} families)"
DEBIAN_FRONTEND=noninteractive $APT_GET install "${FIRMWARE[@]}"

# rockyou as an offline first pass
if [ ! -f /usr/share/wordlists/rockyou.txt ] && [ -f /usr/share/wordlists/rockyou.txt.gz ]; then
  gunzip -f /usr/share/wordlists/rockyou.txt.gz
fi

if [ "$BROAD" = 1 ]; then
  echo "==> --broad: out-of-tree Realtek AC (DKMS). Needs kernel headers + build."
  # linux-headers-kali-arm64 matches the Kali kernel; adjust if the metapackage name differs.
  DEBIAN_FRONTEND=noninteractive $APT_GET install dkms linux-headers-arm64 \
    realtek-rtl88xxau-dkms realtek-rtl8188eus-dkms || true
  echo "   NOTE: realtek-rtl8814au-dkms is packaged 'for kernel < 6.15' and will likely"
  echo "         FAIL to build on a 7.x kernel - do not expect 8814AU here. Verify with:"
  echo "         modinfo 8814au  (absent = the DKMS build did not take)."
fi

echo
echo "==> verify (each line must be OK before the box is attack-ready)"
fail=0
ok()  { echo "  OK   $1"; }
no()  { echo "  MISS $1"; fail=1; }
for t in iw airmon-ng airodump-ng aireplay-ng hcxdumptool hcxpcapngtool tshark cargo; do
  command -v "$t" >/dev/null && ok "$t" || no "$t"; done
# in-tree drivers present for the mainstream pentest cards:
for d in ath9k_htc rt2800usb mt76x2u rtl8187 rtw88_usb; do
  modinfo -F filename "$d" >/dev/null 2>&1 && ok "driver $d (in-tree)" || no "driver $d"; done
# firmware the drivers actually request at bind time:
for f in mediatek/mt7662u.bin mediatek/mt7662u_rom_patch.bin atheros/htc_9271.fw \
         ralink/rt2870.bin realtek/rtl8187l_fw; do
  [ -e "/lib/firmware/$f" ] && ok "fw $f" || echo "  n/a  fw $f (only needed if you own that card)"; done

echo
if [ "$fail" -eq 0 ]; then
  echo "READY. Attach the card in UTM (see guest/README.md), then:"
  echo "  cd ~/wifi-audit/rust/wifi-audit && cargo build --release --offline"
  echo "  sudo ./target/release/wifi-audit            # scan -> pick -> deauth -> capture -> crack"
else
  echo "NOT ready - fix the MISS lines above." >&2
  exit 1
fi
