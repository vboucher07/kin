#!/usr/bin/env python3
"""Merges kinboot, the partition table, updater and node into one Heltec V3 flash image (from 0x0).

Layout (matches common/src/layout.rs and partitions.csv):
  0x000000  kinboot.bin     (<= 32 KiB)
  0x008000  partitions.bin  (<=  4 KiB)
  0x009000..0x010000        0xFF (erased boot state, identity and config)
  0x010000  updater.bin     recovery slot (<= 1984 KiB)
  0x200000  node.bin        slot A (<= 2.5 MiB)

Stdlib only.

    tools/merge.py target/kinboot.bin target/partitions.bin target/node.bin target/updater.bin target/heltec-v3.bin
"""
import sys

OFF_BOOT = 0x000000
MAX_BOOT = 0x008000
OFF_PART = 0x008000
MAX_PART = 0x001000
OFF_RECOVERY = 0x010000
MAX_RECOVERY = 0x1F0000
OFF_SLOT_A = 0x200000
MAX_SLOT_A = 0x280000


def main():
    if len(sys.argv) != 6:
        sys.exit(__doc__)
    boot = open(sys.argv[1], "rb").read()
    part = open(sys.argv[2], "rb").read()
    node = open(sys.argv[3], "rb").read()
    updater = open(sys.argv[4], "rb").read()

    if not boot or len(boot) > MAX_BOOT:
        sys.exit(f"kinboot.bin is {len(boot)} bytes (expected 1..={MAX_BOOT})")
    if not part or len(part) > MAX_PART:
        sys.exit(f"partitions.bin is {len(part)} bytes (expected 1..={MAX_PART})")
    if not node or len(node) > MAX_SLOT_A:
        sys.exit(f"node.bin is {len(node)} bytes (expected 1..={MAX_SLOT_A})")
    if not updater or len(updater) > MAX_RECOVERY:
        sys.exit(f"updater.bin is {len(updater)} bytes (expected 1..={MAX_RECOVERY})")

    img = bytearray(b"\xff" * (OFF_SLOT_A + len(node)))
    img[OFF_BOOT : OFF_BOOT + len(boot)] = boot
    img[OFF_PART : OFF_PART + len(part)] = part
    img[OFF_RECOVERY : OFF_RECOVERY + len(updater)] = updater
    img[OFF_SLOT_A : OFF_SLOT_A + len(node)] = node

    open(sys.argv[5], "wb").write(img)
    print(f"{sys.argv[5]}: {len(img)} bytes (boot {len(boot)}, part {len(part)}, updater {len(updater)}, node {len(node)})")


main()
