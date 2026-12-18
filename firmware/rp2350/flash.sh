#!/usr/bin/env bash
# Builds the RP2350 firmware and flashes every attached Pico 2: boards running this firmware are
# rebooted into the bootloader through their log port at 1200 baud; others must be in BOOTSEL mode
# (hold BOOTSEL while plugging in). Waits for RP2350 drives, mounts them (udisksctl) and copies
# the UF2 to each.
#   firmware/rp2350/flash.sh [EXPECTED_BOARDS]   (default: flash whatever shows up within 10 s)
set -euo pipefail
cd "$(dirname "$0")"
WANT=${1:-0}
cargo build --release
ELF=target/thumbv8m.main-none-eabihf/release/kin-rp2350
UF2=target/kin-rp2350.uf2
python3 -I ../../scripts/elf2uf2.py --family rp2350 "$ELF" "$UF2"

for p in /dev/serial/by-id/usb-kin_kin_rp2350_node_*-if02; do
    [ -e "$p" ] || continue
    echo "rebooting $(basename "$p") into the bootloader"
    timeout 3 stty -F "$p" 1200 2>/dev/null || echo "  (no answer: hold BOOTSEL and replug that board)"
done

drives() { lsblk -rno NAME,LABEL | awk '$2=="RP2350"{print "/dev/"$1}'; }
deadline=$((SECONDS + (WANT > 0 ? 180 : 10)))
while :; do
    n=$(drives | wc -l)
    if [ "$WANT" -gt 0 ] && [ "$n" -ge "$WANT" ]; then break; fi
    if [ "$SECONDS" -ge "$deadline" ]; then break; fi
    sleep 1
done
mapfile -t DEVS < <(drives)
[ "${#DEVS[@]}" -gt 0 ] || { echo "no RP2350 drive found (hold BOOTSEL while plugging in)"; exit 1; }
for d in "${DEVS[@]}"; do
    mnt=$(findmnt -no TARGET --source "$d" | head -1 || true)
    [ -n "$mnt" ] || mnt=$(udisksctl mount -b "$d" | sed -n 's/^Mounted .* at //p')
    [ -n "$mnt" ] || { echo "could not mount $d"; continue; }
    echo "flashing $d ($mnt)"
    cp "$UF2" "$mnt/"
done
sync
echo "flashed ${#DEVS[@]} board(s)"
