#!/usr/bin/env bash
# Build and flash the RAK4631 (nRF52840) over USB UF2.
#
# Double-tap the RAK4631 reset button (or have an existing Kin image running so the 1200-baud
# touch triggers the Adafruit UF2 bootloader) to mount the RAK4631 drive.
set -euo pipefail

cd "$(dirname "$0")"

if [[ -z "${BINDGEN_EXTRA_CLANG_ARGS:-}" ]] && command -v clang >/dev/null 2>&1; then
    export BINDGEN_EXTRA_CLANG_ARGS="-ffreestanding -nostdinc -isystem $(clang -print-resource-dir)/include"
fi

cargo build --release
ELF=target/thumbv7em-none-eabihf/release/kin-nrf52840
UF2=target/kin-nrf52840.uf2
python3 ../../scripts/elf2uf2.py --family nrf52840 "$ELF" "$UF2"

mount_dir() {
    for d in /media/"$USER"/RAK4631 /run/media/"$USER"/RAK4631 /Volumes/RAK4631; do
        if [ -d "$d" ] && [ -f "$d/INFO_UF2.TXT" ]; then
            printf '%s\n' "$d"
            return 0
        fi
    done
    return 1
}

if ! dir=$(mount_dir); then
    # Try touching the log port (if02) at 1200 baud to enter the Adafruit UF2 bootloader.
    for dev in /dev/serial/by-id/*kin*rak4631*if02* /dev/ttyACM*; do
        [ -e "$dev" ] || continue
        stty -F "$dev" 1200 hupcl 2>/dev/null || true
        break
    done
    echo "Waiting for RAK4631 UF2 drive (double-tap RST if not mounted)..."
    for _ in $(seq 1 40); do
        if dir=$(mount_dir); then
            break
        fi
        sleep 0.25
    done
fi

if [ -z "${dir:-}" ]; then
    echo "error: RAK4631 UF2 drive not found" >&2
    exit 1
fi

echo "Copying $UF2 -> $dir/"
cp "$UF2" "$dir/"
sync
echo "Flashed."
