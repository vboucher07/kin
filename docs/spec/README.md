# Kin protocol specification, version 0

This folder describes Kin's protocol on its own: what goes on the wire, how the handshake makes keys,
how a session carries data, and how packets find their way. It is written so that someone could build a
node that talks to Kin from these pages without reading the Rust code. It describes the code as of
release 1.0.0. Where the two differ, the code is right and this text has a bug.

| Page | What |
|---|---|
| [wire.md](wire.md) | Encodings, the type byte, every packet layout, frames, serial framing |
| [handshake.md](handshake.md) | Noise IK and its hybrid post-quantum suites: messages, keys, payload |
| [transport.md](transport.md) | Sessions: data packets, packet numbers, replay, ACKs, streams, flow control |
| [routing.md](routing.md) | Identities and addresses, announces, path requests, relays and labels, re-routes, areas |
| [graph.md](graph.md) | The graph with typed topics, delivery settings, fan-out, services, actions, site time |
| [graph-vectors.txt](graph-vectors.txt) | Test vectors of the graph's types: canonical forms, type hashes, value encodings |
| [capabilities.md](capabilities.md) | Offline permissions, delegation and revocation (#46) |
| [capability-vectors.txt](capability-vectors.txt) | Signed examples for capability tokens |
| [mailbox.md](mailbox.md) | Offline sealed delivery and [vectors](mailbox-vectors.txt) |
| [names.md](names.md) | Global names: labels, grants, zone logs, the root list, resolving, numbers, emergency, DNS on the TUN |
| [limits.md](limits.md) | The frozen format's field limits, and how each part is extended without breaking 1.0.0 nodes |
| [vectors.txt](vectors.txt) | Test vectors made by the implementation, checked by a test |
| [check.py](check.py) | A second, independent implementation of parts of the spec in plain Python, run against the vectors |

## 1. Conventions

- **Byte order.** Fixed-width integers in packets are little-endian unless a layout says otherwise (`u16 LE`,
  `u32 LE`, `u64 LE`). Varints are big-endian, as in QUIC (wire.md §2). The one exception is the LAN beacon's
  port (`u16 BE`, the order sockets use).
- **Layouts** are written `[field size]`, in order, with sizes in bytes. `{…}` is present only when the
  condition next to it holds. `‖` is concatenation. `x[..n]` is the first `n` bytes of `x`.
- **Strings** in derivations (`"kin/dest"`) are their ASCII bytes, with no length and no terminator.
- **MUST / SHOULD** have their RFC 2119 meanings. A receiver that finds something malformed drops the
  packet silently; nothing in Kin answers a bad packet with an error message.
- **Unknown values**: an unknown packet version or type is dropped, so old nodes ignore new features.
  Unknown transport parameters are skipped. Flag bits a layout calls "ignored" are written 0 and not checked.

## 2. Primitives

| Name | Definition |
|---|---|
| BLAKE2s | BLAKE2s-256 (RFC 7693). `BLAKE2s(x)` is unkeyed with a 32-byte output; `BLAKE2s(key = k, x)` keyed |
| HMAC | HMAC (RFC 2104) with BLAKE2s, block 64 bytes: `HMAC(k, x)` |
| HKDF | Noise's HKDF (Noise §4.3): `t = HMAC(ck, ikm)`, `o1 = HMAC(t, 0x01)`, `o2 = HMAC(t, o1 ‖ 0x02)`; `HKDF(ck, ikm)` returns `(o1, o2)` |
| Ed25519 | RFC 8032 (pure Ed25519). A 32-byte seed is an identity |
| X25519 | RFC 7748 |
| ChaCha20-Poly1305 | RFC 8439, 12-byte nonce `0x00000000 ‖ n (u64 LE)` (Noise's nonce) |
| AES-256-GCM | NIST SP 800-38D, 16-byte tag, the same 12-byte nonce |
| ML-KEM-768 | FIPS 203 |
| ML-DSA-65 | FIPS 204, pure (not pre-hashed), with a context string |

## 3. Stability

From 1.0.0, a change that stops old and new nodes from interoperating on a frozen part is a new major
version. Experimental parts can change in a minor version (1.1, 1.2, …), with an entry in `CHANGELOG.md`.

### Frozen in 1.0.0

- Identities, addresses (versions 1 and 2), announces and hash-chain tokens, path requests (routing.md §1–§4).
- Re-routes and hole punching (routing.md §5).
- The handshake, its suites, transport parameters and early data (handshake.md).
- Data packets, ACKs, streams, flow control, datagrams, paths and closing (transport.md §1–§5).
- Packet layouts, frames and link framing: serial (COBS + CRC-16), multi-drop, CAN, Ethernet and KISS (wire.md).

### Experimental

- Areas and everything boundaries do: the DHT, area certificates, hierarchical location numbers and signed
  path segments (routing.md §6).
- Hidden destinations (the first-hop envelope) and pairing.
- Firmware manifests and over-the-air updates.
- The graph (graph.md), global names (names.md), offline grants (capabilities.md) and the mailbox
  (mailbox.md).
- Tunnel datagrams (`kin.ip`, transport.md §5.1).
- The application services (`kin.files`, `kin.forward`, `kin.pipe`, `kin.web`, `kin.http`, SOCKS and the
  others in `kin-apps`) and the local daemon protocol.

An incompatible change to an experimental part uses a new packet sub-type, service name or object version,
so that an older node ignores what it does not know instead of misreading it (§1, "Unknown values"). [limits.md](limits.md) lists each of these. A
node that speaks only the old form then sees the new one as a different service.

### Not specified yet

These exist in the code (all experimental) but are not specified here yet; their layouts are in the module named, and
interoperating nodes can leave them out:

- The DHT run by area boundaries: the type-5 routed envelope and its RPCs (`crates/kin-net/src/dht/wire.rs`),
  its records and the post-quantum records (`dht/record.rs`, `pqrec.rs`).
- Area certificates, hierarchical location numbers and signed path segments (`area.rs`, `path_seg.rs`).
- Hidden destinations (the first-hop envelope) and pairing (CPace, `CONTROL_PAIR_*`).
- Firmware manifests (`kin-net`'s `fw.rs`).
- Congestion control, pacing and loss detection: a sender's private business (transport.md §6 says what
  a peer can rely on).

## 4. Test vectors

`vectors.txt` holds one `name = hex` a line. Every value is made by the implementation from fixed inputs
(`crates/kin-net/tests/spec_vectors.rs`), and `cargo test` fails when the file and the code disagree. The
inputs are:

| Input | Value |
|---|---|
| Alice's identity seed | 32 × `0x11` |
| Bob's identity seed | 32 × `0x22` |
| Application name | `spec.example` |
| Alice's ephemeral X25519 secret | 32 × `0x33` |
| Bob's ephemeral X25519 secret | 32 × `0x44` |
| Alice's link ID / Bob's link ID | `a1a2a3a4` / `b1b2b3b4` |
| Announce sequence | `1765400000000` (Unix ms) |
| Path request ID | 8 × `0x55` |
| Chain step: next value | 32 × `0x77`, slot `220675000` |

Alice is the initiator; Bob is the destination `spec.example`. The vectors walk through one session:
Bob's announce, the two handshake messages, the keys they make, and Alice's first two data packets. Each
page says which vectors belong to it.

`check.py` recomputes the classical part from this text alone: names and addresses, the announce
signature, both handshake messages, the keys, the data packets, re-route values and the serial frame. It
also recomputes graph encodings (`graph-vectors.txt`) and signed capability examples (`capability-vectors.txt`). It uses only the Python standard library, with its own X25519, Ed25519 and ChaCha20-Poly1305:

```sh
python3 -I docs/spec/check.py    # prints each vector it recomputes, exits non-zero on a mismatch
```
