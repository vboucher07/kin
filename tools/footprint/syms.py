# syms.py ELF: prints "size name" for every function/object symbol (ELF32), largest first.
import struct, sys
d = open(sys.argv[1], "rb").read()
shoff, = struct.unpack_from("<I", d, 0x20)
shentsize, shnum, shstrndx = struct.unpack_from("<HHH", d, 0x2E)
secs = [struct.unpack_from("<IIIIIIIIII", d, shoff + i * shentsize) for i in range(shnum)]
out = []
for s in secs:
    if s[1] == 2:
        strt = secs[s[6]][4]
        for k in range(s[5] // 16):
            st_name, st_value, st_size, info, _, _ = struct.unpack_from("<IIIBBH", d, s[4] + k * 16)
            if st_size and (info & 0xF) in (1, 2):
                n = d[strt + st_name : d.index(b"\0", strt + st_name)].decode(errors="replace")
                out.append((st_size, n))
for sz, n in sorted(out, reverse=True):
    print(sz, n)
