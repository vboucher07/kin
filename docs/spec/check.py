#!/usr/bin/env python3
"""A second implementation of the classical parts of the Kin spec (docs/spec/), written from the
spec's text, checked against the vector files in this folder. Standard library only: its own X25519, Ed25519 and
ChaCha20-Poly1305 (slow and not constant time: for checking, never for real keys).

    python3 -I docs/spec/check.py      # exits 1 on the first mismatch
"""
import hashlib
import hmac
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS = dict(
    line.split(" = ", 1)
    for line in open(os.path.join(HERE, "vectors.txt")).read().splitlines()
    if line and not line.startswith("#")
)
checked = 0


def check(name, got):
    global checked
    want = VECTORS[name]
    if got.hex() != want:
        sys.exit(f"MISMATCH {name}\n  spec:   {got.hex()}\n  vector: {want}")
    checked += 1
    print(f"ok  {name}")


# ---- Primitives (README §2) --------------------------------------------------------------------

def blake2s(*parts, key=b""):
    return hashlib.blake2s(b"".join(parts), key=key).digest()


def hmac_b2s(key, *parts):
    return hmac.new(key, b"".join(parts), hashlib.blake2s).digest()


def hkdf(ck, ikm):
    t = hmac_b2s(ck, ikm)
    o1 = hmac_b2s(t, b"\x01")
    return o1, hmac_b2s(t, o1, b"\x02")


P = 2**255 - 19


def x25519(k, u):  # RFC 7748 §5
    k = bytearray(k)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    k = int.from_bytes(k, "little")
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in reversed(range(255)):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        a, b = (x2 + z2) % P, (x2 - z2) % P
        aa, bb = a * a % P, b * b % P
        e = (aa - bb) % P
        c, d = (x3 + z3) % P, (x3 - z3) % P
        da, cb = d * a % P, c * b % P
        x3 = (da + cb) ** 2 % P
        z3 = x1 * (da - cb) ** 2 % P
        x2 = aa * bb % P
        z2 = e * (aa + 121665 * e) % P
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


def x25519_base(k):
    return x25519(k, (9).to_bytes(32, "little"))


# Ed25519 (RFC 8032 §5.1), extended coordinates.
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def _add(p, q):
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a, b = (y1 - x1) * (y2 - x2) % P, (y1 + x1) * (y2 + x2) % P
    c, d = 2 * t1 * t2 * D % P, 2 * z1 * z2 % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return e * f % P, g * h % P, f * g % P, e * h % P


def _mul(s, p):
    q = (0, 1, 1, 0)
    while s:
        if s & 1:
            q = _add(q, p)
        p = _add(p, p)
        s >>= 1
    return q


def _enc(p):
    x, y, z, _ = p
    zi = pow(z, P - 2, P)
    x, y = x * zi % P, y * zi % P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


_GY = 4 * pow(5, P - 2, P) % P
_GX = pow((_GY * _GY - 1) * pow(D * _GY * _GY + 1, P - 2, P), (P + 3) // 8, P)
if (_GX * _GX - (_GY * _GY - 1) * pow(D * _GY * _GY + 1, P - 2, P)) % P:
    _GX = _GX * SQRT_M1 % P
if _GX & 1:
    _GX = P - _GX
G = (_GX, _GY, 1, _GX * _GY % P)


def ed25519_secret(seed):
    h = hashlib.sha512(seed).digest()
    a = bytearray(h[:32])
    a[0] &= 248
    a[31] &= 127
    a[31] |= 64
    return bytes(a), h[32:]


def ed25519_public(seed):
    a, _ = ed25519_secret(seed)
    return _enc(_mul(int.from_bytes(a, "little"), G))


def ed25519_sign(seed, msg):
    a, prefix = ed25519_secret(seed)
    a = int.from_bytes(a, "little")
    pk = _enc(_mul(a, G))
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % L
    rb = _enc(_mul(r, G))
    k = int.from_bytes(hashlib.sha512(rb + pk + msg).digest(), "little") % L
    return rb + ((r + k * a) % L).to_bytes(32, "little")


def ed25519_to_x25519_public(pk):  # handshake.md §2: u = (1 + y) / (1 − y)
    y = int.from_bytes(pk, "little") & ((1 << 255) - 1)
    return ((1 + y) * pow(1 - y, P - 2, P) % P).to_bytes(32, "little")


def _chacha_block(key, counter, nonce):
    def rotl(v, c):
        return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))

    def qr(s, a, b, c, d):
        s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = rotl(s[d] ^ s[a], 16)
        s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = rotl(s[b] ^ s[c], 12)
        s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = rotl(s[d] ^ s[a], 8)
        s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = rotl(s[b] ^ s[c], 7)

    init = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    init += list(struct.unpack("<8I", key)) + [counter] + list(struct.unpack("<3I", nonce))
    s = init[:]
    for _ in range(10):
        qr(s, 0, 4, 8, 12); qr(s, 1, 5, 9, 13); qr(s, 2, 6, 10, 14); qr(s, 3, 7, 11, 15)
        qr(s, 0, 5, 10, 15); qr(s, 1, 6, 11, 12); qr(s, 2, 7, 8, 13); qr(s, 3, 4, 9, 14)
    return struct.pack("<16I", *[(a + b) & 0xFFFFFFFF for a, b in zip(s, init)])


def _chacha20(key, counter, nonce, data):
    out = bytearray()
    for i in range(0, len(data), 64):
        ks = _chacha_block(key, counter + i // 64, nonce)
        out += bytes(a ^ b for a, b in zip(data[i:i + 64], ks))
    return bytes(out)


def _poly1305(key, msg):
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s, acc, p = int.from_bytes(key[16:], "little"), 0, (1 << 130) - 5
    for i in range(0, len(msg), 16):
        acc = (acc + int.from_bytes(msg[i:i + 16] + b"\x01", "little")) * r % p
    return ((acc + s) % (1 << 128)).to_bytes(16, "little")


def nonce(n):  # README §2: 4 zero bytes ‖ n (u64 LE)
    return b"\0" * 4 + struct.pack("<Q", n)


def seal(key, n, ad, pt):  # RFC 8439 §2.8
    otk = _chacha_block(key, 0, nonce(n))[:32]
    ct = _chacha20(key, 1, nonce(n), pt)
    pad = lambda x: b"\0" * (-len(x) % 16)
    mac = ad + pad(ad) + ct + pad(ct) + struct.pack("<QQ", len(ad), len(ct))
    return ct + _poly1305(otk, mac)


# ---- wire.md §2: varints and rates -------------------------------------------------------------

def varint(v):
    for n, tag in ((1, 0), (2, 1), (4, 2), (8, 3)):
        if v < 1 << (8 * n - 2):
            return (v | tag << (8 * n - 2)).to_bytes(n, "big")


F = [65536, 72358, 79889, 88205, 97386, 107523, 118715]


def rate_decode(r):
    return (F[r % 7] << (r // 7)) >> 16


def rate_floor(bps):
    return max(r for r in range(1, 255) if rate_decode(r) <= bps)


for name in VECTORS:
    if name.startswith("varint."):
        check(name, varint(int(name.split(".")[1])))
    if name.startswith("rate.floor."):
        check(name, bytes([rate_floor(int(name.split(".")[2]))]))

# ---- routing.md §1: names and addresses ---------------------------------------------------------

ALICE, BOB = b"\x11" * 32, b"\x22" * 32
name = blake2s(b"kin/name", b"spec.example")[:8]
check("name_hash.spec.example", name)
alice_pk, bob_pk = ed25519_public(ALICE), ed25519_public(BOB)
check("alice.ed25519_public", alice_pk)
check("bob.ed25519_public", bob_pk)
alice_xs, bob_xs = ed25519_secret(ALICE)[0], ed25519_secret(BOB)[0]
check("alice.x25519_secret", alice_xs)
bob_x = ed25519_to_x25519_public(bob_pk)
check("bob.x25519_public", bob_x)
assert x25519_base(bob_xs) == bob_x, "X25519 of the Ed25519 scalar matches the converted key"
bob_addr = blake2s(b"kin/dest", bob_pk, name)[:16]
check("bob.address_v1", bob_addr)

# ---- wire.md §6: Bob's announce -------------------------------------------------------------------

signed = (
    bytes([3 << 3 | 0b010]) + bob_pk + name + struct.pack("<Q", 1765400000000)
    + bytes([0x01 | 0x02]) + varint(2) + b"hi"
)
check("announce.bob", signed + ed25519_sign(BOB, signed) + b"\x00\x00\xff")

# ---- handshake.md: suite 0 ------------------------------------------------------------------------


class Sym:
    def __init__(self, protocol):
        self.h = protocol.ljust(32, b"\0") if len(protocol) <= 32 else blake2s(protocol)
        self.ck, self.k, self.n = self.h, None, 0

    def mix_hash(self, x):
        self.h = blake2s(self.h, x)

    def mix_key(self, x):
        self.ck, self.k = hkdf(self.ck, x)
        self.n = 0

    def encrypt_and_hash(self, p):
        c = seal(self.k, self.n, self.h, p)
        self.n += 1
        self.mix_hash(c)
        return c


alice_link, bob_link = bytes.fromhex("a1a2a3a4"), bytes.fromhex("b1b2b3b4")
payload_a = varint(0) + varint(4) + alice_link
check("handshake.payload_alice", payload_a)
payload_b = varint(0) + varint(4) + bob_link
suite = 0
prologue = b"kin/0" + bytes([suite]) + name + bob_addr


def start():
    st = Sym(b"Noise_IK_25519_ChaChaPoly_BLAKE2s")
    st.mix_hash(prologue)
    st.mix_hash(bob_x)
    return st


ie, re_ = b"\x33" * 32, b"\x44" * 32
st = start()
e_pub = x25519_base(ie)
st.mix_hash(e_pub)
st.mix_key(x25519(ie, bob_x))
enc_s = st.encrypt_and_hash(x25519_base(alice_xs))
st.mix_key(x25519(alice_xs, bob_x))
msg1 = e_pub + enc_s + st.encrypt_and_hash(payload_a)
header1 = (
    bytes([1 << 3 | (len(alice_link) - 1), 0, 0, 255, 255]) + struct.pack("<H", 0xFFFF)
    + bob_addr + alice_link + bytes([suite])
)
check("handshake.init", header1 + msg1)

re_pub = x25519_base(re_)
st.mix_hash(re_pub)
st.mix_key(x25519(re_, e_pub))  # ee
st.mix_key(x25519(re_, x25519_base(alice_xs)))  # se
msg2 = re_pub + st.encrypt_and_hash(payload_b)
header2 = bytes([2 << 3 | (len(bob_link) - 1)]) + alice_link + bob_link + bytes([255]) + struct.pack("<H", 0xFFFF)
check("handshake.resp", header2 + msg2)

k1, k2 = hkdf(st.ck, b"")
path_key = hkdf(st.ck, b"kin path")[0]
check("handshake.initiator_send_key", k1)
check("handshake.initiator_recv_key", k2)
check("handshake.path_key", path_key)
check("handshake.hash", st.h)

# ---- transport.md §1: Alice's data packets -------------------------------------------------------

frames = bytes([0x09, 0x00]) + b"hello"
for pn in (0, 1):
    header = bytes([0 << 3 | 0]) + bob_link + bytes([pn])
    check(f"data.alice.{pn}", header + seal(k1, pn, header, frames))

# ---- routing.md §5 -----------------------------------------------------------------------------

rk = hkdf(path_key, b"kin reroute")[0]
check("reroute.key", rk)
check("reroute.token.1", hmac_b2s(rk, b"token", struct.pack("<I", 1))[:8])
check("reroute.mac.init.1", hmac_b2s(rk, b"init", bob_addr, struct.pack("<I", 1))[:16])
check("punch.token", hmac_b2s(rk, b"punch")[:16])

# ---- wire.md §7, §8, §9 --------------------------------------------------------------------------

check("path_request", bytes([4 << 3, 2]) + bob_addr + b"\x55" * 8)
check("path_refused", bytes([4 << 3 | 1]) + alice_link + bytes([3]))
check("control.punch", bytes([6 << 3 | 2]) + bob_link + b"\x66" * 16)


def crc16(data):  # CRC-16/CCITT-FALSE
    c = 0xFFFF
    for b in data:
        c ^= b << 8
        for _ in range(8):
            c = ((c << 1) ^ 0x1021 if c & 0x8000 else c << 1) & 0xFFFF
    return c


def cobs(data):
    out, block = bytearray(), bytearray()
    for b in data:
        if b == 0:
            out += bytes([len(block) + 1]) + block
            block = bytearray()
        else:
            block.append(b)
            if len(block) == 254:
                out += bytes([255]) + block
                block = bytearray()
    return bytes(out + bytes([len(block) + 1]) + block)


pkt = bytes.fromhex("010002000003")
check("serial.frame", cobs(pkt + struct.pack("<H", crc16(pkt))) + b"\0")

# ---- Graph types (graph.md §3; graph-vectors.txt) -----------------------------------------------

VECTORS.update(
    line.split(" = ", 1)
    for line in open(os.path.join(HERE, "graph-vectors.txt")).read().splitlines()
    if line and not line.startswith("#")
)

# Canonical forms written out from §3.2: the type, then each type it uses, depth first.
JOINT = (
    "type arm.JointState\n  stamp: time\n  name: string<32>\n  position: f32\n"
    "  velocity: f32\n  effort: f32\n"
)
SCAN = (
    "type test.Scan\n  const MODE_FAST: u8 = 2\n  ok: bool\n  id: i16\n  ranges: f32[<4]\n"
    "  raw: bytes<8>\n  origin: test.Point[2]\ntype test.Point\n  x: f64\n  y: f64\n"
)
for name, canon in [("arm.JointState", JOINT), ("test.Scan", SCAN)]:
    check(f"type.{name}.canonical", canon.encode())
    check(f"type.{name}.hash", blake2s(b"kin/type/1", canon.encode())[:16])


def seq(items):  # §3.3: len:varint, then the elements
    return varint(len(items)) + b"".join(items)


check(
    "value.arm.JointState",
    struct.pack("<q", 1765400000000000000) + seq([bytes([c]) for c in b"joint3"])
    + struct.pack("<fff", 1.5, -0.25, 0.0),
)
check(
    "value.test.Scan",
    b"\x01" + struct.pack("<h", -300) + seq([struct.pack("<f", 1.0), struct.pack("<f", 2.5)])
    + seq([b"\xde", b"\xad"]) + struct.pack("<dddd", 0.5, -1.0, 2.0, 0.0),
)


# ---- Catalogs and control messages (graph.md §4, §6, §7.1, §9.1) ---------------------------------


def field(fid, value):  # §4: id:varint len:varint value
    return varint(fid) + varint(len(value)) + value


JOINT_HASH = blake2s(b"kin/type/1", JOINT.encode())[:16]
offer = field(1, varint(1)) + field(4, varint(100))  # reliability: latest; rate 100/s
topic = field(1, b"arm/joint3/state") + field(2, varint(1)) + field(3, JOINT_HASH) + field(4, offer)
service = field(1, b"arm/home") + field(2, varint(2)) + field(3, JOINT_HASH) + field(4, JOINT_HASH)
catalog = field(1, topic) + field(2, service) + field(4, JOINT.encode())
check("catalog.example", catalog)
cat_hash = blake2s(b"kin/catalog/1", catalog)[:16]
check("catalog.example.hash", cat_hash)
check("catalog.example.app_data", b"\x01" + cat_hash)
body = field(1, cat_hash)
check("control.catalog_changed", bytes([8]) + varint(len(body)) + body)
body = field(1, b"/run/kin-graph/a1.sock") + field(2, b"\x5a" * 32)  # §9.1
check("control.local", bytes([11]) + varint(len(body)) + body)
# A SUBSCRIBE with a grant and default delivery settings, and its refusal (§6, §12)
body = field(1, varint(300)) + field(2, b"") + field(3, b"tk")
check("control.subscribe_grant", bytes([3]) + varint(len(body)) + body)
body = field(1, varint(300)) + field(2, varint(2))  # reason 2: not allowed
check("control.refused_not_allowed", bytes([6]) + varint(len(body)) + body)

# Service calls and actions (graph.md §10)
check("service.request", varint(300) + varint(2) + b"tk" + b"abc")
check("service.reply_failed", bytes([4]) + b"stalled")
check("service.goal_reply", bytes([0, 1]) + (0x0102030405060708).to_bytes(8, "little"))

# Site time (graph.md §11): kin.Time, ns i64 LE then error_ns u64 LE, and the type hashes
check("time.reply", (1766000000123456789).to_bytes(8, "little") + (2500).to_bytes(8, "little"))
check("time.request_type", blake2s(b"kin/type/1", b"type kin.TimeRequest\n  sent_ns: i64\n")[:16])
check("time.reply_type", blake2s(b"kin/type/1", b"type kin.Time\n  ns: i64\n  error_ns: u64\n")[:16])


# ---- Sealed values (graph.md §8.2) --------------------------------------------------------------

joint_value = struct.pack("<q", 1765400000000000000) + seq([bytes([c]) for c in b"joint3"]) + struct.pack(
    "<fff", 1.5, -0.25, 0.0
)
node, topic_key, topic_id, epoch, value_seq = b"\x11" * 16, b"\x22" * 32, 1, 2, 300
ad = node + JOINT_HASH + struct.pack("<QQ", topic_id, epoch)
sealed = varint(topic_id) + varint(epoch) + varint(value_seq) + seal(
    topic_key, value_seq, ad, struct.pack("<q", 1765400000000000000) + joint_value
)
check("sealed.example", sealed)
check("sealed.example.signed", sealed + ed25519_sign(b"\x33" * 32, sealed))

# ---- Group values on broadcast links (graph.md §8.3, wire.md §9) --------------------------------

group = blake2s(b"kin/graph/group/0", node, struct.pack("<Q", topic_id))[:8]
check("group.example", group)
check("group.example.packet", bytes([0x37, 6]) + group + sealed)

# ---- Offline capabilities (capabilities.md §6) --------------------------------------------------

VECTORS.update(
    line.split(" = ", 1)
    for line in open(os.path.join(HERE, "capability-vectors.txt")).read().splitlines()
    if line and not line.startswith("#")
)


def capability_link(seed, holder, serial, actions, expiry, depth, resource, parent=bytes(32)):
    body = (ed25519_public(seed) + ed25519_public(holder) + bytes(range(16)) + serial
            + struct.pack("<BQBB", actions, expiry, depth, len(resource)) + resource)
    return body + ed25519_sign(seed, b"kin/cap/1" + parent + body)


root_seed, delegate_seed, caller_seed = (bytes([i]) * 32 for i in (1, 2, 3))
serial = b"\x11" * 16
grant = capability_link(root_seed, delegate_seed, serial, 3, 2_000_000_000, 1, b"graph:arm/**")
check("cap.root", b"KCAP\x01\x01" + grant)
parent_hash = blake2s(b"kin/cap/link/1", grant)
for case, name in [("delegated", b"graph:arm/joint"), ("broader", b"graph:arm2/joint")]:
    child = capability_link(delegate_seed, caller_seed, b"\x22" * 16, 2, 1_900_000_000, 0, name, parent_hash)
    check("cap." + case, b"KCAP\x01\x02" + grant + child)

revoked = b"KCRL\x01" + ed25519_public(root_seed) + struct.pack("<QH", 1, 1) + serial
check("cap.revoked", revoked + ed25519_sign(root_seed, b"kin/cap/revoke/1" + revoked))

# ---- Mailbox (mailbox.md) -----------------------------------------------------------------------

VECTORS.update(
    line.split(" = ", 1)
    for line in open(os.path.join(HERE, "mailbox-vectors.txt")).read().splitlines()
    if line and not line.startswith("#")
)
inbox = blake2s(b"kin/dest", bob_pk, blake2s(b"kin/name", b"kin.node")[:8])[:16]
esk = bytes([0x33]) * 32
header = b"KMB1" + inbox + alice_pk + struct.pack("<Q", 2000000000) + x25519_base(esk)
shared = x25519(esk, ed25519_to_x25519_public(bob_pk))
key = hkdf(blake2s(b"kin/mail/1", header), shared)[0]
box = header + seal(key, 0, header, b"wake" + ed25519_sign(ALICE, header + b"wake"))
check("mail.box", box)
check("mail.pickup", b"\x02" + bob_pk)
check("mail.ack", b"\x03" + blake2s(box))

print(f"{checked} vectors recomputed from the spec")
