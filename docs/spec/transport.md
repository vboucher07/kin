# Transport

What a session does once the handshake is done: it seals and opens data packets, and carries streams,
datagrams and flow control in their frames (wire.md §10). The design follows QUIC (RFC 9000), simplified;
where this page says "as in QUIC", RFC 9000 has the details.

## 1. Data packets

Each direction has its own key (handshake.md §4: `k1` from initiator to responder, `k2` the other way) and its
own 64-bit packet number, starting at 0 and growing by 1 per packet. To send frames:

1. Pick `pn_len` (1–4): enough low bytes that the receiver can tell the number apart from every packet that
   may still be in flight. As in QUIC (RFC 9000 Appendix A.2), cover at least twice the distance from the
   largest number the peer has acknowledged.
2. Write the header (wire.md §4) with the peer's link ID and the low `pn_len` bytes of the number.
3. Encrypt the frames with the suite's AEAD: key `k`, nonce `0x00000000 ‖ pn (u64 LE)` with the **full**
   packet number, associated data = the header. Append the 16-byte tag.

A packet number is never reused with a key; a sender stops at 2⁶² packets.

The associated data is always the header with the **receiver's link ID** in it, even when a relayed path
puts a relay's label on the wire instead (routing.md §4): the last relay writes the receiver's link ID back,
so the receiver sees the header the sender authenticated. Vectors: `data.alice.0` and `data.alice.1` are
Alice's packets 0 and 1, each carrying `09 00 68656c6c6f`.

To receive:

1. Find the session by the link ID (the receiver chose it, so it knows its length).
2. Recover the full packet number as in QUIC (RFC 9000 Appendix A.3): the value nearest to
   `largest received + 1` whose low `pn_len` bytes match.
3. Drop the packet if the number is older than the replay window or already seen. Then open it; a tag
   that fails drops the packet. Only after the tag checks does the number count as seen and may move the
   window. A forged packet can never move it.

The replay window is a bitmap of the last `W` numbers below the largest one received (`W` = 2 048 on PCs,
64 on microcontrollers). Anything at or below `largest − W` is dropped.

## 2. Acknowledgements and loss

Every packet whose frames include anything but ACK and PADDING is **ack-eliciting**. A receiver keeps the
packet numbers it got as ranges and sends an ACK frame (wire.md §10):

- after 2 ack-eliciting packets, at once when packets arrive out of order or with a gap, and at the latest
  25 ms (`max_ack_delay`) after the first unacknowledged one;
- in every packet it sends anyway.

The ACK delay field is the time in microseconds between receiving the largest acknowledged packet and
sending the ACK, so the sender can take it out of its RTT sample. Once a sender learns that an ACK it sent
was acknowledged, it stops repeating ranges up to that ACK's largest number.

How a sender decides a packet is lost is its own business (§6; Kin's is close to RFC 9002's, with
more tolerance for reordering). What it retransmits is the **frames**, in new packets with new numbers, never the old bytes. Stream data,
flow-control credit, RESET_STREAM and STOP_SENDING are sent again until acknowledged or no longer needed;
datagrams, PING and PADDING never are.

## 3. Streams

A stream ID is `index << 2 | uni << 1 | opener`, as in QUIC: `opener` is 0 for streams opened by the
handshake's initiator and 1 for the responder's; `uni` is 1 for unidirectional streams, where only the
opener sends. Indexes count up per opener and kind. A STREAM frame for a stream index the peer may open but
hasn't yet opens it, and every lower index of that kind.

**Opening credit**: each side says in the handshake how many streams of each kind the other may open
(transport parameters 4 and 5), and raises it later with MAX_STREAMS, as cumulative counts. A frame for a
stream beyond that credit closes the session with STREAM_LIMIT_ERROR.

**Data** is a byte sequence per direction, sent in STREAM frames at offsets; FIN marks its end and fixes its
**final size**. The receiver delivers bytes in order. Data beyond, or contradicting, a known final size is
FINAL_SIZE_ERROR.

**Reset and stop** (as in QUIC): RESET_STREAM abandons the sender's direction; its final size is what had been
sent, and counts against flow control. STOP_SENDING asks the peer to reset its direction, with the code
given. An application may use any error code; the transport itself uses 1 (a message's deadline passed),
2 (the receiver refused a message) and 3 (a newer message replaced it).

**Messages**: a message is a unidirectional stream written whole and finished at once. A sender may give it
a deadline, after which it resets it with code 1 if it isn't fully acknowledged. A sender may also give it a
**key** (local, never sent): a new message with the same key replaces the older ones, which are reset with
code 3 (**superseded**) if they aren't fully acknowledged. A slow path then carries the newest message, not a
queue of old ones. The receiver learns of each reset message, so it can account for every stream ID.

## 4. Flow control

As in QUIC: a receiver gives credit for the session (transport parameter 2, then MAX_DATA) and for each
stream (parameter 3, then MAX_STREAM_DATA), as absolute offsets: "you may send up to byte N". The session
credit counts the highest offset received on every stream, reset streams included. A sender that exceeds
either credit closes the session with FLOW_CONTROL_ERROR. Credit only grows; a smaller value is ignored.

## 5. Datagrams, paths and closing

- **DATAGRAM** frames carry unreliable application data: delivered at most once, never retransmitted, not
  flow-controlled. A datagram must fit in one packet.
- **PATH_HINT** tells the peer an address it may reach the sender at directly (opaque, at most 48 bytes; the
  node uses it to try a direct path, routing.md §5).
- **CLOSE** ends the session. Codes (QUIC's): 0 no error, 1 internal error, 3 flow-control error,
  4 stream-limit error, 5 stream-state error, 6 final-size error, 10 protocol violation. The reason is
  informative. A session that hears nothing for the idle timeout (60 s by default) is dropped without CLOSE.
  A side that wants to keep a quiet session alive sends PING.
- **Key update** isn't defined in version 0: key phase is always 0. A later version may define it as an
  extension (§7).

### 5.1 Tunnel datagrams (`kin.ip`)

> **Experimental.** This part can change in a 1.x minor version ([README §3](README.md#3-stability)).

`kin tun` carries one IPv6 packet per DATAGRAM on a session to the peer's `kin.ip` destination, without
the parts of its header both ends know:

```
[sequence u32 BE][IPv6 header bytes 0..4][next header][hop limit][IPv6 payload]
```

Bytes 0..4 of the IPv6 header hold the version (6), the traffic class and the flow label. The receiver
rebuilds the 40-byte header: the payload length is what follows the hop limit, the source is the peer's
`kin.ip` address and the destination its own (`fd00::/8`, from the two destinations' addresses). A datagram
shorter than 10 bytes, or whose version isn't 6, is dropped. A sender only sends packets from its own
`kin.ip` address to the peer's, so a peer can't send packets claiming another's address.

The sequence counts the datagrams the session has sent, from 0, wrapping at 2^32. The receiver uses it to
deliver packets to its TUN device in order: TCP inside the tunnel reads reordering as loss. A packet that
arrives ahead of a missing one is held until the missing one arrives, or until the oldest held packet has
waited the hold time; then the missing one is given up on. A packet behind the next expected one (it came
after its gap was given up on) is delivered at once. The hold is the receiver's choice; `kin tun` uses 1.25 ×
the longest a gap needed to fill over about the last second, plus 1 ms, at most 50 ms.

## 6. What the sender decides alone

Congestion control (Kin uses BBR-style pacing on PCs), pacing, how frames are packed, retransmission
timing and the packet-number length beyond the rule in §1 are each sender's choice, and a receiver must not
depend on them. A receiver can rely only on: packet numbers grow, a packet's frames are complete, and
everything else on this page.

## 7. Extensions

A receiver drops a packet that contains a frame type it doesn't know (wire.md §10), and a packet with a key
phase other than 0. So after 1.0.0, new frame types and key update are added as **extensions**, each with a
number, and used only with a peer that asked for them:

- A node lists the extensions it supports in transport parameter 9 (`extensions`, handshake.md §5), in its
  initiation or response. 1.0.0 defines none, so a 1.0.0 node sends none, or only reserved values.
- A sender uses a frame type or a key phase defined by extension `n` only in a session whose peer listed
  `n`. A frame type that is not part of 1.0.0 is never sent to a peer that didn't list its extension.
- A receiver ignores extension numbers it doesn't know.
- The definition of an extension says what it adds and which frame types or key phases it uses. Each frame
  type belongs to 1.0.0 or to exactly one extension.

Everything else is extended by the rules in README §1: unknown packet versions, packet types, hop sub-kinds
and transport parameters are dropped or skipped, and those changes need no extension number.

### 7.1 Reserved values

A rule to ignore unknown values only keeps working if receivers see unknown values: otherwise
implementations start to reject them, and the extension points stop working (RFC 8701; RFC 9000 §18.1). So
some values are reserved, never get a meaning, and are sent now and then:

| Field | Reserved values | Sent |
|---|---|---|
| Transport parameter ID (handshake.md §5) | `27 + 31·n` (27, 58, …) | in about half the initiations and responses, with a value of 0–4 bytes |
| Hop sub-kind (wire.md §9) | `27 + 31·n`, `n` = 0–7 (27, 58, …, 244) | to a neighbour, after about one liveness probe in eight: `[type][sub-kind][1–8 bytes]` |
| Extension number (§7) | `27 + 31·n` | not sent by 1.0.0 |

A receiver treats them like any unknown value: it skips the parameter, drops the hop packet, and ignores the
extension number. Nodes send them only on interfaces of at least 1 Mbit/s, so they cost nothing on LoRa and
slow serial links. Kin's implementation sends them unless `NodeConfig::grease` is off.

Announce flag bits, beacon flag bits and capability bits are reserved for later use, not as reserved values:
a node that set them at random would make them unusable for the meaning a later version gives them.

