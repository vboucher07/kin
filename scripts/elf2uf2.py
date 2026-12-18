#!/usr/bin/env python3
"""Converts a 32-bit little-endian ELF into a UF2 flash image.

Stdlib only. Supports:
  - rp2350:   family 0xe48bff59 (RP2350 ARM-S), with the RP2350-E10 absolute block (0xe48bff57)
  - nrf52840: family 0xada52840 (Adafruit nRF52 UF2 bootloader, e.g. RAK4631)

    scripts/elf2uf2.py --family <rp2350|nrf52840> <input.elf> <output.uf2>
"""
import argparse
import struct
import sys

UF2_MAGIC_START0 = 0x0A324655
UF2_MAGIC_START1 = 0x9E5D5157
UF2_MAGIC_END = 0x0AB16F30
UF2_FLAG_FAMILY_ID = 0x00002000

FAMILY_RP2XXX_ABSOLUTE = 0xE48BFF57
FAMILY_RP2350_ARM_S = 0xE48BFF59
FAMILY_NRF52840 = 0xADA52840

PT_LOAD = 1
PAGE_SIZE = 256

FAMILIES = {
    "rp2350": (FAMILY_RP2350_ARM_S, 0x10000000, 0x11000000, True),
    "nrf52840": (FAMILY_NRF52840, 0x00000000, 0x00100000, False),
}


def load_pages(elf: bytes, flash_start: int, flash_end: int) -> dict[int, bytearray]:
    if elf[:4] != b"\x7fELF" or elf[4] != 1 or elf[5] != 1:
        sys.exit("not a 32-bit little-endian ELF")
    phoff, = struct.unpack_from("<I", elf, 28)
    phentsize, phnum = struct.unpack_from("<HH", elf, 42)
    pages: dict[int, bytearray] = {}
    for i in range(phnum):
        p_type, p_offset, _vaddr, p_paddr, p_filesz, _memsz, _flags, _align = struct.unpack_from(
            "<IIIIIIII", elf, phoff + i * phentsize
        )
        if p_type != PT_LOAD or p_filesz == 0:
            continue
        if p_paddr < flash_start or p_paddr + p_filesz > flash_end:
            sys.exit(
                f"PT_LOAD segment {p_paddr:#010x}..{p_paddr + p_filesz:#010x} "
                f"outside flash {flash_start:#010x}..{flash_end:#010x}"
            )
        data = elf[p_offset : p_offset + p_filesz]
        pos = 0
        while pos < len(data):
            addr = p_paddr + pos
            page_addr = addr & ~(PAGE_SIZE - 1)
            page_off = addr - page_addr
            take = min(PAGE_SIZE - page_off, len(data) - pos)
            page = pages.setdefault(page_addr, bytearray(PAGE_SIZE))
            page[page_off : page_off + take] = data[pos : pos + take]
            pos += take
    if not pages:
        sys.exit("no loadable segments found in ELF")
    return pages


def uf2_block(addr: int, data: bytes, block_no: int, num_blocks: int, family_id: int) -> bytes:
    assert len(data) <= 476
    hdr = struct.pack(
        "<IIIIIIII",
        UF2_MAGIC_START0,
        UF2_MAGIC_START1,
        UF2_FLAG_FAMILY_ID,
        addr,
        len(data),
        block_no,
        num_blocks,
        family_id,
    )
    pad = b"\x00" * (476 - len(data))
    return hdr + data + pad + struct.pack("<I", UF2_MAGIC_END)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--family", required=True, choices=sorted(FAMILIES))
    ap.add_argument("input")
    ap.add_argument("output")
    args = ap.parse_args()

    family_id, flash_start, flash_end, add_e10 = FAMILIES[args.family]
    with open(args.input, "rb") as f:
        elf = f.read()
    pages = load_pages(elf, flash_start, flash_end)
    addrs = sorted(pages)

    out = bytearray()
    if add_e10:
        # RP2350-E10 workaround: one absolute-family dummy block at 0x10ffff00 before the ARM-S
        # image (same as picotool's default --abs-block).
        out += uf2_block(0x10FFFF00, b"\xef" * PAGE_SIZE, 0, 2, FAMILY_RP2XXX_ABSOLUTE)

    num_blocks = len(addrs)
    for idx, addr in enumerate(addrs):
        out += uf2_block(addr, bytes(pages[addr]), idx, num_blocks, family_id)

    with open(args.output, "wb") as f:
        f.write(out)
    print(
        f"{args.output}: {len(out)} bytes ({num_blocks} data blocks, "
        f"{addrs[0]:#010x}..{addrs[-1] + PAGE_SIZE:#010x}, family {family_id:#010x})"
    )


if __name__ == "__main__":
    main()
