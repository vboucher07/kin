#!/usr/bin/env bash
# Builds the footprint probe for the MCU targets (min-size profile, LTO) and prints section
# sizes in bytes plus the static RAM of the MCU `Node`. No tools beyond cargo, rust-lld and
# python3 (which parses the ELF).
#   measure.sh                 # current API
#   FEATURES=m1 measure.sh     # end-of-M1 API (no messages / urgency / resets)
#   TARGETS="thumbv6m-none-eabi" measure.sh
set -euo pipefail
cd "$(dirname "$0")"
TARGETS="${TARGETS:-thumbv6m-none-eabi thumbv7em-none-eabihf}"
FEATURES="${FEATURES:-}"
export RUSTFLAGS="-C link-arg=-T$PWD/link.ld -C link-arg=--gc-sections"
for t in $TARGETS; do
  cargo build -q --profile min-size --target "$t" ${FEATURES:+--features "$FEATURES"}
  python3 -I - "target/$t/min-size/footprint" "$t" <<'PY'
import struct, sys
path, target = sys.argv[1:3]
d = open(path, "rb").read()
assert d[:4] == b"\x7fELF" and d[4] == 1, "expects ELF32"
shoff, = struct.unpack_from("<I", d, 0x20)
shentsize, shnum, shstrndx = struct.unpack_from("<HHH", d, 0x2E)
secs = []
for i in range(shnum):
    secs.append(struct.unpack_from("<IIIIIIIIII", d, shoff + i * shentsize))
def name(strtab, off):
    return d[strtab + off : d.index(b"\0", strtab + off)].decode()
stroff = secs[shstrndx][4]
sz = {}
sym = None
for s in secs:
    n = name(stroff, s[0])
    if n in (".text", ".rodata", ".data", ".bss"):
        sz[n] = s[5]
    if s[1] == 2:  # SYMTAB
        strt = secs[s[6]][4]
        for k in range(s[5] // 16):
            st_name, st_value, st_size, *_ = struct.unpack_from("<IIIBBH", d, s[4] + k * 16)
            if name(strt, st_name) == "NODE":
                sym = st_size
t, r, dd, b = (sz.get(k, 0) for k in (".text", ".rodata", ".data", ".bss"))
flash = t + r + dd
print(f"{target}: .text {t}  .rodata {r}  .data {dd}  .bss {b}  | flash {flash} B ({flash/1024:.1f} KiB)"
      f"  | MCU Node static RAM {sym} B ({(sym or 0)/1024:.1f} KiB)")
print(f"  budget (128 KiB flash / 32 KiB RAM): flash {flash/131072:.0%}, probe RAM (.data+.bss) {(dd+b)/32768:.0%}")
PY
done
