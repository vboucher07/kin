#!/usr/bin/env python3
"""Packs rtboot's ELF into an ESP32-S3 second-stage bootloader image (what the ROM loads from 0x0).

Format: 24-byte header (magic 0xE9, segment count, SPI mode DIO, 8 MB / 80 MHz, entry), 16-byte
extended header (chip ID 9, hash appended), one segment per allocated section with contents
(address, length, data padded to 4 bytes), XOR checksum (seed 0xEF) in the last byte of a 16-byte
block, then SHA-256 of everything before it. Stdlib only.

    tools/elf2boot.py target/xtensa-esp32s3-none-elf/release/rtboot rtboot.bin
"""
import hashlib
import struct
import sys

SHT_NOBITS = 8
SHF_ALLOC = 2


def sections(elf):
    if elf[:4] != b"\x7fELF" or elf[4] != 1 or elf[5] != 1:
        sys.exit("not a 32-bit little-endian ELF")
    entry, = struct.unpack_from("<I", elf, 24)
    shoff, = struct.unpack_from("<I", elf, 32)
    shentsize, shnum = struct.unpack_from("<HH", elf, 46)
    out = []
    for i in range(shnum):
        _, typ, flags, addr, off, size = struct.unpack_from("<IIIIII", elf, shoff + i * shentsize)
        if flags & SHF_ALLOC and typ != SHT_NOBITS and size > 0:
            out.append((addr, elf[off:off + size]))
    out.sort()
    merged = []
    for addr, data in out:  # join sections that touch (e.g. .rodata + .data)
        if merged and merged[-1][0] + len(merged[-1][1]) == addr:
            merged[-1] = (merged[-1][0], merged[-1][1] + data)
        else:
            merged.append((addr, data))
    return entry, merged


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    elf = open(sys.argv[1], "rb").read()
    entry, segs = sections(elf)
    img = bytearray(struct.pack("<BBBBI", 0xE9, len(segs), 2, 0x3F, entry))
    # WP pin, SPI pin drive x3, chip ID, min rev, min rev full, max rev full, reserved x4, hash appended
    img += struct.pack("<B3sHBHH4sB", 0xEE, b"\0\0\0", 9, 0, 0, 0xFFFF, b"\0" * 4, 1)
    checksum = 0xEF
    for addr, data in segs:
        data = data + b"\0" * (-len(data) % 4)
        img += struct.pack("<II", addr, len(data)) + data
        for b in data:
            checksum ^= b
    img += b"\0" * (15 - len(img) % 16)
    img.append(checksum)
    img += hashlib.sha256(img).digest()
    if len(img) > 0x8000:
        sys.exit(f"bootloader image is {len(img)} bytes, over the 32 KiB before the partition table")
    open(sys.argv[2], "wb").write(img)
    for addr, data in segs:
        print(f"  segment {addr:#010x} {len(data):6} bytes")
    print(f"{sys.argv[2]}: {len(img)} bytes, entry {entry:#010x}")


main()
