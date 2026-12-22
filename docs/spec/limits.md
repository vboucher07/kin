# Limits of the frozen format

This page lists every field of the parts frozen in 1.0.0 ([README §3](README.md#3-stability)) whose size or
range could run out, what it allows, and why that is enough or how a later version goes past it without
breaking older nodes. It was written for 1.0.0 (#203) and is kept up to date when a field's use changes.

## Ways to extend

A later version extends the frozen format only through these. Each is something a 1.0.0 node already
ignores or skips:

| Where | How | Ignored by 1.0.0 because |
|---|---|---|
| Whole packet | `version` 1–2 in the type byte, or 3 followed by an extended version byte | packets of another version are dropped (wire.md §3) |
| New packet kind | type 7; path-request member `100`; hop sub-kinds 7–255 (wire.md §9) | unassigned types and sub-kinds are dropped |
| Destination features and suites | cap bits 7–27 in the capability bytes after the first (wire.md §6) | unknown cap bits are ignored |
| Session features | transport parameters 10 and up | unknown parameters are skipped (handshake.md §5) |
| New frames, key update | an extension listed in transport parameter 9 (transport.md §7) | a sender uses them only with a peer that listed the extension |
| LAN beacon | bytes after the network tag; flag bits 1–7 | ignored (wire.md §9) |
| Path refused | reason values 7–255 | read as 0, "other" |

A packet layout that ends with an exact length (path request, announce metric) is extended only with a new
version or type.

## Fields

| Field | Range | Enough because |
|---|---|---|
| Address | 16 bytes of BLAKE2s | Finding a second key for someone else's address takes 2^128 work. Two keys of one's own with the same address take about 2^64; that only lets the owner of both keys answer to one address with either, which gains nothing a single key doesn't. |
| Name hash | 8 bytes | Separates a node's applications; it is not what makes an address unforgeable. |
| Announce sequence | u64 Unix ms, at most 2^63 − 1 | About 292 million years. |
| Chain slot | sequence / 8 000, carried as u32 LE in the step | 2^32 slots of 8 s is about 1 089 years from 1970. |
| Hop count | 6 bits, at most 32 relays | Paths beyond 32 relays inside one area aren't expected; areas and the backbone shorten paths. |
| Rate byte | 1 bit/s to about 84 Gbit/s in steps of 10.4 %, 255 unlimited | Rates only steer routing and pace sessions. A link faster than 84 Gbit/s is written as about 84 Gbit/s, so two such links look alike to routing. One session doesn't approach that rate. |
| Path MTU | u16, `0xFFFF` none yet | Up to 65 534 bytes; the largest Ethernet jumbo frame is about 9 000. |
| Link ID / label | 1–8 bytes (3 flag bits) | Relays use 4 bytes: about 4 × 10^9 labels per relay. |
| Packet number | 64-bit counter, 1–4 bytes sent | 2^64 packets per session; the bytes sent cover far more packets in flight than any window. |
| Key phase | 1 bit, always 0 | Key update is an extension (transport.md §7). See "Key use" below. |
| Stream IDs, offsets, flow-control credit | varints up to 2^62 − 1 | As QUIC. |
| MAX_STREAMS | at most 2^60 | As QUIC. |
| Re-route counter | u32 per session | Four billion re-routes in one session. |
| ML-KEM key record request | chunk index and count 1 byte, offset and max chunk u16 | A record is 1 280 bytes; a later KEM goes with a later address version, whose record the request returns for that destination. |
| Handshake fragments | index and count 1 byte, offset u16 | 255 fragments and a 65 535-byte body; a post-quantum initiation is about 2.5 KB. |
| Capability bits | 28 (7 in each of up to 4 bytes) | 1.0.0 uses 7. |
| Transport parameter IDs | varint | Unlimited. |
| Frame types | varint | Unlimited; new ones need an extension. |
| Path-refused reason | 1 byte | Unknown values read as 0. |
| Trace cost and queue delay | 1 byte each, capped at 255 | Diagnostics only. |
| Serial frames | CRC-16/CCITT over each packet | Detects line errors; integrity comes from the session's AEAD tag. |

## Key use

A session encrypts every packet under one key; 1.0.0 has no key update. RFC 9001 §6.6 gives the limits QUIC
uses for one key: for AES-256-GCM, 2^23 packets for confidentiality at its chosen margin and 2^52 forged
packets for integrity; for ChaCha20-Poly1305, more packets than a session can send and 2^36 forged packets.
A long, fast session with AES-256-GCM passes 2^23 packets in seconds. That limit is a conservative bound,
not a known attack, but key update is the first extension planned after 1.0.0 (transport.md §7). Until
then a node may close a session and open a new one when it wants a fresh key.

## Reserved bits and values

Each reserved or ignored bit is written as 0 and not checked, so a later version can use it:

| Bit or value | Where checked |
|---|---|
| Announce flag bit 2 | `Announce::parse` ignores it |
| Cap bits not defined | `Announce::has_cap` reads only what is asked |
| Beacon flag bits 1–7, bytes after the tag | `Beacon::parse` ignores them (test and Kani `control_any`) |
| Unknown transport parameters | skipped (Kani `transport_params_skip_unknown`) |
| Unknown frame type | the packet is dropped, the session goes on (`an_unknown_frame_drops_only_its_packet`) |
| Key phase 1 | the packet is dropped |
| Type 7, path-request member `100`, unknown hop sub-kinds | dropped |

Transport parameter IDs and hop sub-kinds of the form `27 + 31·n` are reserved and never defined; nodes
send them now and then so that receivers keep skipping unknown values (transport.md §7.1).
