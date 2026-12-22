# Wire format

How Kin's packets are laid out. A packet is what one interface carries in one piece: a UDP datagram,
an Ethernet frame's payload, a LoRa packet, or a serial frame (§8). Kin adds no outer header.

## 1. Sizes

| Name | Bytes |
|---|---|
| Destination address | 16 |
| Name hash | 8 |
| Area ID | 8 |
| Ed25519 / X25519 public key | 32 |
| Ed25519 signature | 64 |
| AEAD tag | 16 |
| Link ID / label | 1 to 8 (relays always use 4) |
| Truncated packet number | 1 to 4 |
| ML-KEM-768 encapsulation key / ciphertext | 1 184 / 1 088 |
| Post-quantum ID, chain token | 32 each |

## 2. Encodings

**Varint** (QUIC's, RFC 9000 §16): the top two bits of the first byte give the length, the rest is the value,
big-endian.

| First bits | Length | Values |
|---|---|---|
| `00` | 1 | 0 to 63 |
| `01` | 2 | 0 to 16 383 |
| `10` | 4 | 0 to 2³⁰ − 1 |
| `11` | 8 | 0 to 2⁶² − 1 |

A writer uses the shortest form. A reader accepts any form whose value fits. Vectors: `varint.*`.

**Rate byte**: a bit rate on a log scale, one byte.

| Byte | Rate |
|---|---|
| `0` | zero; as a minimum rate, "anything" |
| `1`–`254` | `2^(r/7)` bit/s, rounded down, from 1 bit/s to about 84 Gbit/s; steps of 10.4 % |
| `255` | unlimited (no link counted yet) |

To stay exact without floating point, `decode(r) = (F[r mod 7] << (r div 7)) >> 16` with
`F = [65536, 72358, 79889, 88205, 97386, 107523, 118715]`. A capacity is written as the largest byte whose
rate is at most the capacity (never overstated); a minimum rate as the smallest byte whose rate is at least
it. Vectors: `rate.floor.*`.

## 3. The type byte

Every packet starts with one byte:

```text
 bit  7 6    5 4 3    2 1 0
      version  type    flags
```

`version` is 0. A packet with any other version is dropped (3 is reserved for "an extended version byte
follows").

| Type | Packet | Flags |
|---|---|---|
| 0 | data (§4) | bits 1–0: packet-number length − 1; bit 2: key phase |
| 1 | handshake initiation, or re-route initiation (§5.1, §5.3) | label length − 1 |
| 2 | handshake response, or re-route response (§5.2, §5.3) | forward label length − 1 |
| 3 | announce (§6) | bit 0: global (G); bit 1: capabilities (C); bit 2: ignored |
| 4 | path request and its family (§7) | which member, below |
| 5 | routed envelope (DHT; not in this version, README §3) | envelope kind |
| 6 | link-local control (§9) | control kind |
| 7 | unassigned: dropped | |

**Hop byte.** Initiations, announces, path requests and their relatives carry one. Bits 5–0 count the
relays the packet has passed (each relay adds 1 before forwarding). A packet whose count would exceed 32
is dropped. Bit 7 means "an area ID follows" (initiations, KEM requests and handshake fragments only; on an
announce or path request it is malformed). Bit 6 marks a re-route on an initiation, and on an announce's
path metric means "a hop on this path recovers lost packets" (§6).

## 4. Data packet

```text
[type 0 | key phase << 2 | pn_len − 1][link ID: L][packet number: pn_len, LE][ciphertext][tag 16]
```

The link ID is the one the **receiver** chose (the handshake told the sender its length, so `L` needs no
length field). On relayed paths this position holds a relay's 4-byte label instead (routing.md §4). The
packet number is the low `pn_len` bytes of the sender's 64-bit counter, little-endian. Key phase is 0;
packets with key phase 1 are dropped (key update isn't defined yet). Encryption: transport.md §1.
Vectors: `data.alice.*`.

## 5. Handshake packets

### 5.1 Initiation (type 1)

```text
[type 1 | L − 1][hops 1][min rate 1][forward rate 1][reverse rate 1][path MTU u16 LE]
[destination address 16]{[area ID 8] if hop bit 7}[reverse label: L]
[suite 1][Noise message 1]
```

| Field | Meaning |
|---|---|
| hops | hop byte (§3) |
| min rate | rate byte: the initiator asks every relay to refuse unless it can carry this much |
| forward / reverse rate | rate bytes: the slowest link so far in each direction; each relay lowers them |
| path MTU | the smallest MTU so far; each relay lowers it. `0xFFFF`: no limit yet |
| destination | the address the initiator wants |
| area ID | the destination's area, added by the boundary where the initiation enters the backbone |
| reverse label | where to send packets back: the initiator's own link ID, then each relay's label |
| suite | the cipher suite (handshake.md §1) |

Everything before `suite` except the destination may be rewritten by relays, so it isn't authenticated.
The destination and the suite are bound into the handshake's prologue. The Noise message runs to the end
of the packet: its length depends on the suite (handshake.md §3). Vector: `handshake.init`.

### 5.2 Response (type 2)

```text
[type 2 | F − 1][label: L][forward label: F][path rate 1][path MTU u16 LE][Noise message 2]
```

`label` is the label of the hop receiving the packet (the initiator's link ID when it arrives there), so
the receiver knows `L`. `forward label` is what the next hop towards the responder wants on packets sent
its way: the responder writes its own link ID, and each relay rewrites it with its own. `path rate` is the
initiation's forward rate as it arrived (the initiator's pacing limit); `path MTU` starts as the
initiation's and each hop back lowers it. None of these is authenticated. Vector: `handshake.resp`.

### 5.3 Re-route (types 1 and 2, hop bit 6)

A re-route moves an existing session onto a new path without a new handshake (routing.md §5). It uses the
initiation and response headers above, up to and including the labels, and replaces the rest:

```text
re-route initiation:  [initiation header, hop bit 6 set][token 8][counter u32 LE][MAC 16]
re-route response:    [response header][counter u32 LE][MAC 16]
```

A re-route response carries no flag: the initiator reads a type-2 packet as one when its label is the link
ID of an established session that is waiting for a re-route, and as a handshake response otherwise.

## 6. Announce (type 3)

```text
[type 3 | flags][public key 32][name hash 8][sequence u64 LE]
{[area ID 8] if G}{[caps 1–4] if C}{[post-quantum ID 32] if caps bit 4}{[chain token 32] if caps bit 6}
[app data length varint][app data]
[signature 64]
[hops 1][cost varint][rate 1]
```

The **signature** is Ed25519 by `public key` over every byte before it, the type byte included. The last
three fields are the **path metric**, unsigned because relays rewrite it: `hops` (a hop byte; bit 6 means
a hop recovers packets), the sum of interface costs, and the bottleneck rate byte. The destination sends
`00 00 ff`. Bytes after the metric make the packet malformed.

Flags: **G** (bit 0) means a global announce: it may travel beyond its area, and names its area. **C** (bit 1)
means a capability byte follows, written only when not 0:

| Cap bit | Meaning |
|---|---|
| 0 | accepts AES-256-GCM data packets (suites 2, 3, 7) |
| 1 | accepts early data in initiations |
| 2 | accepts the hybrid post-quantum suites (1, 3) |
| 3 | requires a post-quantum suite, even on paths too small for one initiation (fragments, §7) |
| 4 | version-2 address: the post-quantum ID follows (routing.md §1) |
| 5 | accepts the suites that authenticate the initiator with ML-KEM too (5, 7) |
| 6 | a hash-chain token follows the post-quantum ID; the sequence is a multiple of 8 000 (routing.md §3) |
| 7 | another capability byte follows |

Each capability byte after the first carries 7 more cap bits in its bits 0–6 (cap bits 7–13, 14–20 and
21–27, low bit first), and sets bit 7 when another follows. At most 3 follow the first, and the last is not
0. 1.0.0 defines no cap bit above 6 and writes no further byte; a receiver ignores cap bits it doesn't know.
A later version advertises new suites and features here.

`sequence` is the destination's announce counter; nodes use Unix milliseconds. Values above 2⁶³ − 1 are
dropped. The address isn't sent: receivers derive it (routing.md §1). An empty local announce is 117 bytes.
Vectors: `announce.bob`, `announce.bob_v2_chain`.

## 7. Path requests and their family (type 4)

The three flag bits say which packet it is:

| Flags | Packet | Layout after the type byte |
|---|---|---|
| `000` | path request | `[hops 1][destination 16][request ID 8]` |
| `001` | path refused | `[label: L][reason 1]` |
| `010` | trace request | `[label: L][ttl 1][probe ID 4]` |
| `110` | trace reply | `[label: L][probe ID 4][kind 1][rate 1][cost 1][queue ms 1]` |
| `011` | ML-KEM key request | `[hops 1][destination 16]{[area 8] if hop bit 7}[request ID 8][chunk index 1][max chunk u16 LE]` |
| `111` | ML-KEM key reply | `[request ID 8][chunk index 1][chunk count 1][offset u16 LE][chunk…]` |
| `101` | handshake fragment | `[hops 1][min rate 1][forward rate 1][reverse rate 1][path MTU u16 LE][destination 16]{[area 8]}[L − 1: 1][reverse label: L][fragment index 1][fragment count 1][offset u16 LE][chunk…]` |
| `100` | unassigned: dropped | |

- **Path request**: "who has a path to this destination?" It floods like an announce; the random request
  ID suppresses duplicates. A node that knows the destination answers by sending the destination's latest
  announce back the way the request came. Trailing bytes make it malformed. Vector: `path_request`.
- **Path refused**: a relay's "no" to an initiation, sent back along the reverse label. Reasons: 0 other,
  1 no route, 2 the minimum rate can't be met, 3 busy (relay share used up), 4 hop limit, 5 too big for the
  next hop's MTU, 6 route this area another way. Unknown reasons read as 0. Unauthenticated: the initiator
  takes it as "try later or elsewhere", never as proof. Vector: `path_refused`.
- **Trace**: follows a session's labels like data. Each relay decrements `ttl`; the one that takes it to 0,
  or the session's far end, answers with the rate, cost (capped at 255) and current queue delay (ms, capped
  at 255) of its link towards the destination. `kind`: 0 relay, 1 far end. Diagnostics only.
- **ML-KEM key request / reply**: fetches a destination's signed ML-KEM-768 key record
  (`ek 1184 ‖ dsa_hash 32 ‖ Ed25519 signature 64` over `"kin/kem/1" ‖ public key ‖ ek ‖ dsa_hash`)
  when it isn't cached, in chunks of at most `max chunk` bytes. Chunk index `0xFF` asks for all chunks.
- **Handshake fragment**: a post-quantum initiation cut into pieces for a path whose MTU can't carry it
  whole (cap bit 3). The header fields are the initiation's (§5.1). The initiation's body, everything after
  its reverse label (`suite ‖ Noise message 1`), is cut into equal chunks (the last shorter); fragment `i`
  carries the chunk at byte `offset` of the body. Relays forward each fragment on its own, as they would an
  initiation, without joining them. The destination joins the chunks of fragments that arrive with the same
  reverse label and handles the result as one initiation.

## 8. Serial framing

On byte streams (UART, USB serial) each packet is sent as `COBS(packet ‖ crc16 LE) ‖ 0x00`. COBS
(Consistent Overhead Byte Stuffing) removes every zero byte, so `0x00` only ever ends a frame, and a
receiver joining mid-stream resynchronises at the next zero. The CRC is CRC-16/CCITT-FALSE (polynomial
`0x1021`, initial `0xFFFF`, no reflection, no final XOR) over the packet; a frame whose CRC fails is
dropped. Vector: `serial.frame` (the packet `010002000003`).

## 9. Link-local control (type 6)

Answered by the link driver or the node that received it, never forwarded. The flag bits are the kind.

| Kind | Packet | Layout after the type byte |
|---|---|---|
| 0 | echo request: "what address do you see me at?" | 19 zero bytes (so the reply is never larger) |
| 1 | echo reply | the requester's address as seen: IPv4 ‖ port (6 bytes) or IPv6 ‖ port (18), at most 19 |
| 2 | punch: opens the sender's NAT towards a peer | `[link ID: L][token 16]` (routing.md §5) |
| 3 | LAN beacon, multicast | `[version 0][flags 1][port u16 BE][network tag 8]`; flag bit 0: waiting to be paired; other flag bits and any bytes after the tag are ignored |
| 4–6 | pairing (not in this version) | |
| 7 | hop packets: a second byte gives the sub-kind, below | |

| Hop sub-kind | Packet | Layout after `[type][sub-kind]` |
|---|---|---|
| 0 | hop-recovery frame | `[seq u16 LE][packet]` |
| 1 | hop-recovery ACK | `[largest seq u16 LE][mask u32 LE]` |
| 2 | liveness probe | `[nonce 4]` |
| 3 | liveness answer | `[nonce 4]`, the probe's |
| 4 | hop-sealed packet | `[ephemeral X25519 public key 32][ciphertext and tag]` |
| 5 | source-routed initiation (signed path segments; not in this version) | |
| 6 | group value (graph.md §8.3) | `[group 8][sealed value]`: for the endpoints that joined `group` |
| 27, 58, …, 244 (`27 + 31·n`) | reserved, never defined: sent now and then and dropped (transport.md §7.1) | any |

Other sub-kinds are dropped.

- **Hop recovery** (interfaces with `arq=on`) wraps each unicast packet sent on a lossy link with a 16-bit
  per-neighbour sequence number. The receiver unwraps and handles the packet, and acknowledges every second
  frame, at once on a gap, or after a short delay: `mask` bit `i` set means `largest − 1 − i` was received.
  The sender resends an unacknowledged frame once, then forgets it (end-to-end recovery takes over).
- **Liveness**: a node probes a neighbour it routes through that has been quiet for a while; every node
  answers with the same nonce. Three unanswered probes in a row mark the neighbour lost, but only if it has
  ever answered one.
- **Hop sealing** hides an initiation's clear-text header (destination, area, reverse label, suite) from
  eavesdroppers on a link. A node that knows the next hop's static X25519 key `H` (from its announce) may
  send a handshake initiation, ML-KEM key request or handshake fragment to it sealed: with a fresh X25519
  key pair `(x, X)`, `key = BLAKE2s("kin/hop-seal/0" ‖ X ‖ H ‖ X25519(x, H))`, and the ciphertext is
  ChaCha20-Poly1305 with that key, nonce 0, associated data the first 34 bytes (`[type][4][X]`), over the
  whole inner packet. The next hop opens it and handles the inner packet as if it had come in clear; any
  other inner packet type is dropped. Nodes don't seal on links slower than 1 kbit/s or where the sealed
  packet wouldn't fit the MTU.
Vector: `control.punch`.

## 10. Frames

A data packet's plaintext is a sequence of frames. Each starts with a varint type; all fields are varints
unless noted. A frame type the receiver doesn't know makes the rest of the plaintext unreadable, so the
packet is dropped. A frame without a length field must be the last in the packet.

| Type | Frame | Fields after the type |
|---|---|---|
| `0x00` | PADDING | none (each padding byte is one frame) |
| `0x01` | PING | none: asks for an ACK |
| `0x02` | DATAGRAM | data, to the end of the packet |
| `0x03` | DATAGRAM with length | length, data |
| `0x04` | ACK | largest acknowledged, ACK delay (µs), range count, first range, then (gap, range) × (count − 1) |
| `0x05` | MAX_DATA | maximum data |
| `0x06` | MAX_STREAM_DATA | stream ID, maximum data |
| `0x07` | CLOSE | error code, reason length, reason (UTF-8 by convention) |
| `0x08`–`0x0f` | STREAM | stream ID, {offset if bit `0x04`}, {length if bit `0x02`}, data; bit `0x01`: FIN |
| `0x10` | RESET_STREAM | stream ID, error code, final size |
| `0x11` | STOP_SENDING | stream ID, error code |
| `0x12` / `0x13` | MAX_STREAMS bidirectional / unidirectional | maximum streams (at most 2⁶⁰) |
| `0x14` | PATH_HINT | length (at most 48), opaque bytes: how to reach the sender directly |

STREAM without the offset bit starts at offset 0; without the length bit its data runs to the end of the
packet. ACK ranges are QUIC's (RFC 9000 §19.3.1): the first range covers `largest − first range ..= largest`;
each following pair skips `gap + 1` packet numbers below the previous range's smallest, then covers
`range + 1` numbers. The semantics of each frame: transport.md.

The first data packet in the vectors carries `09 00 68656c6c6f`: STREAM with FIN, stream 0, `hello`.
