#!/usr/bin/env bash
# Builds and packages ready-to-flash firmware image(s) for one board.
#
#   scripts/build-firmware.sh <rp2040|rp2350|nrf52840|heltec-v3|esp32c6> <out-dir> [prefix]
#
# Outputs written to <out-dir> (default prefix: "kin"):
#   rp2040:    <prefix>-rp2040.uf2
#   rp2350:    <prefix>-rp2350.uf2
#   nrf52840:  <prefix>-nrf52840.uf2
#   heltec-v3: <prefix>-heltec-v3.bin     (full flash image from 0x0: kinboot, partitions, updater, slot A)
#              <prefix>-heltec-v3-app.bin (app image for `kin fw push` OTA or flashing at 0x200000)
#              <prefix>-heltec-v3-updater.bin (recovery updater image for flashing at 0x10000)
#   esp32c6:   <prefix>-esp32c6.bin       (merged image from 0x0: ESP-IDF bootloader, partitions, node)
set -euo pipefail

board=${1:?usage: $0 <rp2040|rp2350|nrf52840|heltec-v3|esp32c6> <out-dir> [prefix]}
outdir=${2:?usage: $0 <rp2040|rp2350|nrf52840|heltec-v3|esp32c6> <out-dir> [prefix]}
prefix=${3:-kin}

root=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$outdir"
outdir=$(cd "$outdir" && pwd)

find_llvm_nm() {
    local host sysroot
    sysroot=$(rustc --print sysroot)
    host=$(rustc -vV | awk '/^host: / {print $2}')
    if [[ -x "$sysroot/lib/rustlib/$host/bin/llvm-nm" ]]; then
        echo "$sysroot/lib/rustlib/$host/bin/llvm-nm"
    elif command -v llvm-nm >/dev/null 2>&1; then
        echo llvm-nm
    else
        echo nm
    fi
}

check_node_bss() {
    local nm_tool=$1
    local elf=$2
    local line
    line=$("$nm_tool" -S -C "$elf" | grep -E '::NODE$' | head -1 || true)
    if [[ -z $line ]]; then
        echo "error: NODE symbol not found in $elf" >&2
        exit 1
    fi
    echo "NODE symbol: $line"
    if ! grep -Eq ' [bB] ' <<< "$line"; then
        echo "error: NODE must be in .bss (type b), not .data: $line" >&2
        exit 1
    fi
}

case "$board" in
    rp2040)
        cd "$root/firmware/rp2040"
        cargo build --release --locked
        elf=target/thumbv6m-none-eabi/release/kin-rp2040
        check_node_bss "$(find_llvm_nm)" "$elf"
        elf2uf2-rs "$elf" "$outdir/$prefix-rp2040.uf2"
        ;;
    rp2350)
        cd "$root/firmware/rp2350"
        cargo build --release --locked
        elf=target/thumbv8m.main-none-eabihf/release/kin-rp2350
        check_node_bss "$(find_llvm_nm)" "$elf"
        python3 -I "$root/scripts/elf2uf2.py" --family rp2350 "$elf" "$outdir/$prefix-rp2350.uf2"
        ;;
    nrf52840)
        cd "$root/firmware/nrf52840"
        if [[ -z "${BINDGEN_EXTRA_CLANG_ARGS:-}" ]] && command -v clang >/dev/null 2>&1; then
            export BINDGEN_EXTRA_CLANG_ARGS="-ffreestanding -nostdinc -isystem $(clang -print-resource-dir)/include"
        fi
        cargo build --release --locked
        elf=target/thumbv7em-none-eabihf/release/kin-nrf52840
        check_node_bss "$(find_llvm_nm)" "$elf"
        python3 -I "$root/scripts/elf2uf2.py" --family nrf52840 "$elf" "$outdir/$prefix-nrf52840.uf2"
        ;;
    heltec-v3)
        cd "$root/firmware/heltec-v3"
        cargo build --release --locked -p kinboot -p kin-heltec-v3
        ./build-updater.sh
        t=target/xtensa-esp32s3-none-elf/release
        check_node_bss xtensa-esp32s3-elf-nm "$t/node"
        python3 -I tools/elf2boot.py "$t/kinboot" target/kinboot.bin
        espflash partition-table --to-binary -o target/partitions.bin partitions.csv
        espflash save-image --chip esp32s3 --flash-size 8mb "$t/node" "$outdir/$prefix-heltec-v3-app.bin"
        cp target/kin-updater-heltec-v3.bin "$outdir/$prefix-heltec-v3-updater.bin"
        python3 -I tools/merge.py target/kinboot.bin target/partitions.bin \
            "$outdir/$prefix-heltec-v3-app.bin" "$outdir/$prefix-heltec-v3-updater.bin" \
            "$outdir/$prefix-heltec-v3.bin"
        ;;
    esp32c6)
        cd "$root/firmware/esp32c6"
        cargo build --release --locked
        elf=target/riscv32imac-unknown-none-elf/release/node
        check_node_bss "$(find_llvm_nm)" "$elf"
        espflash save-image --chip esp32c6 --merge --skip-padding --flash-size 4mb \
            --partition-table partitions.csv "$elf" "$outdir/$prefix-esp32c6.bin"
        ;;
    *)
        echo "unknown board: $board (expected rp2040, rp2350, nrf52840, heltec-v3, or esp32c6)" >&2
        exit 1
        ;;
esac
