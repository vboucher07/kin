#!/usr/bin/env bash
# Provision or reflash a Heltec V3 board over USB (CP2102 auto-reset: no button).
#
#   ./flash.sh <port> [all|boot|app|recovery|config FILE]...
#
# <port> is a serial device path (prefer `/dev/serial/by-path/...` or `/dev/serial/by-id/...`
# over `/dev/ttyUSBn`, which can shuffle across re-enumeration).
#   all       kinboot + partition table + updater in recovery + node in slot A + fresh boot state (default)
#   boot      kinboot only (keeps images, state, identity, config)
#   app       node into slot A and clears the boot state (USB dev loop; OTA uses `kin fw push`)
#   recovery  updater into the recovery slot (build link variants with build-updater.sh)
#   config F  a config blob made by `kin fw config` (owner key, name, Wi-Fi …) at 0xC000
# Identity (0xB000) is never written: a board keeps its address across reflashes.
set -euo pipefail
# File arguments are relative to where the script was run from, not to this directory.
args=()
for a in "$@"; do
  if [[ ${prev:-} == config ]]; then a=$(realpath -- "$a"); [[ -f $a ]] || { echo "no config file $a" >&2; exit 1; }; fi
  args+=("$a"); prev=$a
done
set -- "${args[@]}"
cd "$(dirname "$0")"

port=${1:?usage: $0 <serial-port e.g. /dev/ttyUSB0> [all|boot|app|recovery|config FILE]...}
shift
[[ -e $port ]] || { echo "no board at $port" >&2; ls /dev/serial/by-path/ 2>/dev/null >&2 || true; exit 1; }
mac=$(espflash board-info --non-interactive --port "$port" 2>&1 | awk '/MAC address/ {print $3}')
echo "== heltec-v3 ($mac) at $port"

. ~/export-esp.sh
cargo build --release -p kinboot -p kin-heltec-v3 2>&1 | grep -E '^(error|warning: unused)' -A5 || true
T=target/xtensa-esp32s3-none-elf/release
python3 -I tools/elf2boot.py $T/kinboot target/kinboot.bin >/dev/null
espflash partition-table --to-binary -o target/partitions.bin partitions.csv >/dev/null
espflash save-image --chip esp32s3 --flash-size 8mb $T/node target/node.bin >/dev/null

# Quiet on success, the whole output on failure.
wb() {
  local out
  out=$(espflash write-bin --non-interactive --chip esp32s3 --port "$port" "$1" "$2" 2>&1) || { echo "$out" >&2; echo "== FAILED writing $2 at $1" >&2; exit 1; }
  echo "wrote $(basename "$2") at $1"
}
erase_state() { espflash erase-region --non-interactive --chip esp32s3 --port "$port" 0x9000 0x2000 2>&1 | tail -1; }

[[ $# -eq 0 ]] && set -- all
for step in "$@"; do
  if [[ $step == all ]]; then
    ./build-updater.sh >/dev/null
    break
  fi
done
while [[ $# -gt 0 ]]; do
  case $1 in
    all) wb 0x10000 target/kin-updater-heltec-v3.bin; wb 0x200000 target/node.bin; erase_state
         wb 0x8000 target/partitions.bin; wb 0x0 target/kinboot.bin ;;
    boot) wb 0x0 target/kinboot.bin ;;
    app) wb 0x200000 target/node.bin; erase_state ;;
    recovery) [[ -f target/kin-updater-heltec-v3.bin ]] || ./build-updater.sh >/dev/null
              wb 0x10000 target/kin-updater-heltec-v3.bin ;;
    config) wb 0xC000 "${2:?config FILE}"; shift ;;
    *) echo "unknown step $1" >&2; exit 1 ;;
  esac
  shift
done
echo "== done: $port"
