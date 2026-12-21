#!/usr/bin/env bash
# Build the Kin-only recovery updater for the Heltec V3. Pass links as Cargo features, for example:
#   ./build-updater.sh link-uart,link-wifi
set -euo pipefail
cd "$(dirname "$0")"

features=${1:-link-uart,link-lora,link-wifi,link-ble}
case ",$features," in
  *,link-uart,*) ;;
  *) echo "link-uart is required for the Heltec updater" >&2; exit 1 ;;
esac

source "${ESP_ENV:-${ESPUP_EXPORT_FILE:-$HOME/export-esp.sh}}"
cargo build --release --locked -p kin-heltec-v3 --bin updater --no-default-features --features "updater,$features"
elf=target/xtensa-esp32s3-none-elf/release/updater
image=target/kin-updater-heltec-v3.bin
espflash save-image --chip esp32s3 --flash-size 8mb --flash-mode dio --flash-freq 80mhz \
  --partition-table partitions.csv --target-app-partition recovery "$elf" "$image"
size=$(wc -c < "$image")
limit=$((0x1f0000))
if (( size > limit )); then
  echo "updater image is $size bytes; recovery slot budget is $limit" >&2
  exit 1
fi
echo "$image: $size / $limit bytes ($(awk -v n="$size" -v m="$limit" 'BEGIN { printf "%.1f%%", 100*n/m }'))"
