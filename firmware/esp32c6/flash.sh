#!/usr/bin/env bash
# Flash ESP32-C6 boards over their own USB (USB-Serial-JTAG: no button, espflash resets the chip
# into the ROM loader).
#
#   ./flash.sh <port> [app|config FILE]...
#
# <port> is the board's serial device path (prefer `/dev/serial/by-id/...` or `/dev/serial/by-path/...`
# over `/dev/ttyACMn`, which can shuffle across re-enumeration).
#   app       ESP-IDF bootloader + partitions.csv + the node (default)
#   config F  a config blob made by `kin fw config` (name, Wi-Fi …) at 0x3F1000; takes effect at the
#             next boot (`app` reboots, or press reset)
# The identity seed (0x3F0000) is never written here: a board keeps its address across reflashes.
set -euo pipefail
# File arguments are relative to where the script was run from, not to this directory.
args=()
for a in "$@"; do
  if [[ ${prev:-} == config ]]; then a=$(realpath -- "$a"); [[ -f $a ]] || { echo "no config file $a" >&2; exit 1; }; fi
  args+=("$a"); prev=$a
done
set -- "${args[@]}"
cd "$(dirname "$0")"

port=${1:?usage: $0 <serial-port e.g. /dev/ttyACM0> [app|config FILE]...}
shift
[[ -e $port ]] || { echo "no board at $port" >&2; ls /dev/serial/by-id/ 2>/dev/null >&2 || true; exit 1; }

cargo build --release 2>&1 | grep -E '^(error|warning)' -A5 || true
elf=target/riscv32imac-unknown-none-elf/release/node

# Quiet on success, the whole output on failure.
run() {
  local out
  out=$("$@" 2>&1) || { echo "$out" >&2; echo "== FAILED: $*" >&2; exit 1; }
}

[[ $# -eq 0 ]] && set -- app
while [[ $# -gt 0 ]]; do
  case $1 in
    app) run espflash flash --non-interactive --chip esp32c6 --port "$port" --partition-table partitions.csv "$elf"
         echo "flashed node" ;;
    config) run espflash write-bin --non-interactive --chip esp32c6 --port "$port" 0x3F1000 "${2:?config FILE}"
            echo "wrote config"; shift ;;
    *) echo "unknown step $1" >&2; exit 1 ;;
  esac
  shift
done
