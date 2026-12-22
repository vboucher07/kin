# Proofs

Machine-checked properties of Kin, next to its tests. A test checks the inputs someone thought of; these
check every input up to a stated size.

| What | Tool | Where |
|---|---|---|
| The wire decoders never panic and round-trip | [Kani](https://model-checking.github.io/kani/) (bounded model checking of the Rust itself) | `crates/kin-net/src/proofs/` |
| Replay window, packet numbers, sequence arithmetic | Lean 4 via [Aeneas](https://github.com/AeneasVerif/aeneas) (the Rust translated to Lean) | `docs/proofs/lean/` |
| The handshake, pairing and announce chains | [Tamarin](https://tamarin-prover.com/) | [`docs/model/`](../model/README.md) |

## Kani: the wire decoders

Every decoder that reads bytes from the network gets a harness. The input is a buffer whose every byte, and
whose length, is symbolic: Kani turns the decoder into a formula and a SAT solver checks it for **all** byte
values at every length up to the bound, not for samples. Each harness proves:

- **No panic** on any input: no out-of-bounds index or slice, no arithmetic overflow, no `unwrap` on a
  failure, no failed `assert` inside the decoder.
- **Round trip**: whatever a decoder accepts, its encoder writes back. Where the format has one encoding for
  each value, the bytes come back identical (`encode(decode(b)) == b`); where it accepts several (varints in a
  longer form than needed), re-decoding gives the same value (`decode(encode(decode(b))) == decode(b)`).
- Facts that callers rely on, listed per harness below.

Run them on Linux (`--features dht` adds the DHT harnesses, `-Z stubbing` the firmware ones). All 40 take about
80 minutes one after another, and the largest needs 16 GB of memory, so after a change run the harnesses of the
decoders it touched:

```sh
cargo install --locked kani-verifier && cargo kani setup   # once
cargo kani -p kin-net --features dht -Z stubbing
```

One harness: add `--exact --harness proofs::packet::announce_any`. The `#[kani::unwind(n)]` on each harness
bounds its loops; Kani fails the harness (it doesn't pass it silently) if a loop could run longer, so a bound
too small shows up as a failure, never as a missed case.

### The harnesses

| Harness | Decoder | Input bound | Proves besides no panic | Time, peak memory |
|---|---|---|---|---|
| `varint::decode_any` | `wire::varint::decode` | 0–9 bytes | reads only the announced length; value ≤ 2^62−1; re-encodes to the same bytes at that length | < 10 s |
| `varint::encode_round_trip` | `wire::varint::encode` | every `u64` | shortest form; decodes back; refuses only values > 2^62−1 | < 10 s |
| `frame::frame_round_trip_short` | `wire::frame::FrameIter`, frame types 0x00–0x03 | 0–8 bytes | every frame decoded re-encodes (`encoded_len` exact) and decodes to itself | 6 min, 15 GB |
| `frame::frame_round_trip_ack` | the same, ACK (0x04) | 0–8 bytes | the same | 6 min, 14 GB |
| `frame::frame_round_trip_control` | the same, 0x05–0x07 | 0–8 bytes | the same | 6 min, 14 GB |
| `frame::frame_round_trip_control_high` | the same, 0x10–0x3f | 0–8 bytes | the same | 6 min, 14 GB |
| `frame::frame_round_trip_stream` | the same, STREAM (0x08–0x0f) | 0–8 bytes | the same | 6 min, 14 GB |
| `frame::frame_round_trip_long_type` | the same, two-byte types (0x40–0xff first byte) | 0–8 bytes | the same | 9 min, 15 GB |
| `frame::frames_stop_after_error` | `FrameIter` | 0–4 bytes | after an error it yields nothing more | 5 min, 12 GB |
| `frame::ack_ranges_any` | ACK ranges | 0–12 bytes | ranges come largest first, never below 0, a gap of ≥ 1 between them, as many as announced | 5 min, 10 GB |
| `packet::type_byte_any` | `TypeByte::parse`, `peek_type` | every byte | encodes back to itself | < 10 s |
| `packet::data_packet_any` | `DataPacket::parse` | 0–32 bytes, label 0–9 | header ‖ payload is the packet; payload ≥ tag; the header writes back identically | < 10 s |
| `packet::handshake_init_any` | `HandshakeInit::parse`, `InitHeader::parse` | 0–180 bytes | both agree; `encoded_len` is the packet's length | 44 s, 3 GB |
| `packet::handshake_init_round_trip` | the same | 121–140 bytes | writes back identically but for the re-route bit | 2 min, 13 GB |
| `packet::init_header_any` | `InitHeader::parse` | 0–40 bytes | reported length is inside the packet and matches the fields | < 10 s |
| `packet::handshake_resp_any` | `HandshakeResp::parse`, `RespHeader::parse` | 0–72 bytes, label 0–9 | both agree; writes back identically | 48 s, 3 GB |
| `packet::resp_header_any` | `RespHeader::parse` | 0–24 bytes | reported length is inside the packet | < 10 s |
| `packet::path_request_any` | `PathRequest::parse` | 0–28 bytes | writes back to bytes that parse the same | < 10 s |
| `packet::path_small_any` | `PathRefused`, `TraceRequest`, `TraceReply` | 0–16 bytes, label 0–9 | round trip (trace packets byte-identical) | 14 s |
| `packet::kem_request_any` | `KemRequest::parse` (post-quantum key fetch) | 0–40 bytes | writes back to as many bytes, parsing the same | 15 s |
| `packet::kem_reply_any` | `KemReply::parse` | 0–24 bytes | the chunk lies inside the key record; writes back identically | < 10 s |
| `packet::handshake_frag_any` | `HandshakeFrag::parse` | 0–48 bytes | header and chunk make up the packet; writes back to bytes that parse the same | 44 s, 2 GB |
| `packet::control_any` | `Beacon::parse`, `parse_echo_reply`, `parse_punch` | 0–32 bytes | beacon writes back its first 13 bytes (later ones are ignored); the punch's link ID and token have their lengths | < 10 s |
| `packet::announce_any` | `Announce::parse`, `rewrite_announce_metric` | 0–152 bytes (including capability bytes after the first) | signed bytes are the packet's prefix; rewriting the metric with the parsed one re-parses the same (identical bytes when the cost was minimal); a chain token only with a sequence on a slot | 46 min, under 16 GB (run it in a scope capped at 16 GB) |
| `packet::transport_params_decode_any` | `TransportParams::decode` | 0–16 bytes | no panic | 4 min, 7 GB |
| `packet::transport_params_round_trip_ints` | `TransportParams::encode`, `decode` | a 1-byte link ID and one of the five integer parameters, any value | encodes (`encoded_len` exact) and decodes to itself | 9 min, 14 GB |
| `packet::transport_params_round_trip_extensions` | the same | an extension list of one number, any value | encodes (`encoded_len` exact) and decodes to itself | 3 min |
| `packet::transport_params_skip_unknown` | `TransportParams::decode` | a parameter with an unknown 1-byte ID and a 0–2 byte value, before or after a link ID | decodes as without it | 1 min |
| `packet::transport_params_round_trip_link_early` | the same | an 8-byte link ID, early data (any time, 4 bytes), both flags | the same | 4 min, 8 GB |
| `packet::packet_number_any` | `decode_packet_number` (RFC 9000 A.3) | every `u64`, length 0–5 | no panic for any input; a number within half the window of the expected one decodes to itself | < 10 s |
| `packet::packet_number_len_then_decode` | `packet_number_len` (A.2) then decoding | every `u64` | the sender's length and the receiver's decoding agree whenever the receiver has seen at least what was acked; refusals only for non-growing numbers or > 2^31 unacked | < 10 s |
| `area::area_info_any` | `AreaInfo::parse` | 0–470 bytes (largest + 1) | writes back identically; the location flag matches the grant, the post-quantum flag the area hash | 4 min |
| `area::cert_and_grant_any` | `AreaCert::parse`, `LocationGrant::parse` | their sizes | write back identically | < 10 s |
| `area::location_any` | `Location::from_area_id` | every area ID | one location, one ID | < 10 s |
| `dht::envelope_and_message_any` | `dht::wire::parse_envelope`, `parse_message` (with FIND_PART, PART, STORE_PART) | header + 0–130 bytes | writes back identically but for the hop count | 5 min |
| `dht::locator_any` | `dht::record::parse_locator` | 0–160 bytes | 1–4 entries; re-encodes to at most the input's length (exactly, with minimal length varints) | 3 min, 13 GB |
| `pqrec::pq_dest_any` | `pqrec::parse_dest` (pq-dest record) | 0–6 643 bytes | accepts only 6 642 bytes (version 2, with the chain checkpoint); the signed part is everything before the two signatures | 48 s |
| `pqrec::pq_area_any` | `pqrec::parse_area` (pq-area record) | up to one byte past the largest (32 boundaries) | accepts only `area_len(count)` bytes with 1–32 boundaries | 6 min |
| `dht::locator_round_trip_empty` | `build_locator` then `parse_locator` | empty announce and certificate, any time and signature | parses back to the same parts | 65 s, 4 GB |
| `dht::locator_round_trip_short` | the same | 4-byte announce and certificate | the same | 38 s, 6 GB |
| `fw::manifest_any` | `fw::Manifest::decode` (both formats) | 0–4 097 bytes | accepts only the length `manifest_len` gives; a format-1 manifest encodes back identically | 19 s |
| `fw::config_any` | `fw::config::Config::parse` | 0–64 bytes | every entry it serves lies inside the blob | 54 s, 2 GB |
| `capability::token_any` | `wire::capability::decode` (one output slot, field validation stubbed) | 0–184 bytes | every accepted input has one link with a seven-byte resource and re-encodes byte for byte | 84 s |
| `mailbox::request_any` | `mailbox::decode` | 0–1967 bytes | accepted requests have exact frame lengths and bounded token and sealed value slices | < 10 s |
| `graph::str_any` | `graph::codec::Str::get` (`string<4>`) | 0–7 bytes | takes the length prefix (any varint length) and that many bytes; never more than the bound | 51 s |
| `graph::seq_any` | `graph::codec::Bytes::get`, `Seq::get` (`bytes<3>`, `u16[<3]`) | 0–9 bytes | within the bound; a sequence takes its prefix and exactly its elements, and yields that many | 13 s |
| `graph::bool_any` | `bool::get` | every byte | accepts exactly 0 and 1 | < 10 s |
| `graph::control_any` | `graph::control::parse` (framing; the body is stubbed) | 0–8 bytes | never reports more bytes used than given; a complete message uses its header plus its body | < 10 s |
| `graph::control_body_changed` | `graph::control::body_of` (`CATALOG_CHANGED`) | 0–4 bytes | no panic | 67 s, 3.4 GB |
| `graph::control_body_subscribe` | the same (`SUBSCRIBE`; delivery settings stubbed) | 0–4 bytes | no panic | 4.5 min, 9.9 GB (capped at 13 GB) |
| `graph::control_body_subscribed` | the same (`SUBSCRIBED`; delivery settings and fixed-length fields stubbed) | 0–4 bytes | no panic | 6.5 min, 11.9 GB (run in a scope capped at 13 GB) |
| `graph::control_fixed_fields` | `graph::control::key32`, `hash16`, `group8` (keys, hashes and groups in control messages) | 0–33 bytes | accepted exactly at 32, 16 or 8 bytes, and then those bytes | < 10 s |
| `graph::control_body_broadcast` | the same (`BROADCAST`) | 0–4 bytes | no panic | 2.5 min, 6.3 GB |
| `graph::control_body_unsubscribe` | the same (`UNSUBSCRIBE`) | 0–4 bytes | no panic | 2.5 min, 6.2 GB |
| `graph::control_body_refused` | the same (`REFUSED`) | 0–4 bytes | no panic | 2.5 min, 6.2 GB |
| `graph::control_body_topic_key` | the same (`TOPIC_KEY`) | 0–4 bytes | no panic | 2.5 min, 7.1 GB |
| `graph::control_body_local` | the same (`LOCAL`) | 0–4 bytes | no panic | 37 s, 2.6 GB |
| `graph::service_request_any` | `service::parse_request` (§10) | 0–6 bytes | no panic; token within its bound; body is the input's tail | 4 s, 0.9 GB |
| `graph::service_reply_any` | `parse_reply`, `parse_outcome`, `parse_cancel_reply` | 0–6 bytes | no panic | 67 s, 2.9 GB |
| `graph::service_action_any` | `parse_action`, `parse_goal_reply`, `parse_feedback` | 0–10 bytes | no panic; exact lengths | 4 s, 0.9 GB |
| `graph::time_reply_any` | `time::parse_reply` (§11) | 0–17 bytes | no panic; only 16 bytes accepted | 4 s, 0.9 GB |
| `graph::time_estimate_any` | `time::estimate`, `error_after`, `site_time` | any two samples, any time | no panic or overflow; error at least half the best round trip | 4 s, 0.5 GB |
| `graph::group_packet_any` | `node::parse_group` (group values, wire.md §9 hop sub-kind 6) | 0–14 bytes | the group and payload are the bytes after the header | < 10 s |
| `graph::sealed_any` | `graph::sealed::parse` (signed or not) | 0–28 bytes | the ciphertext, tag and signature are the bytes after the head, in order | < 10 s |
| `graph::value_head_any` | `graph::control::ValueHead::parse` | 0–20 bytes | the value is exactly the bytes after the head | < 10 s |
| `graph::name_any` | `graph::catalog::valid_name_bytes` | 0–6 bytes | an accepted name is non-empty ASCII, so the UTF-8 decode after it cannot fail | < 10 s |
| `graph::delivery_any` | `graph::catalog::Delivery::parse` | 0–4 bytes | no panic | 6 min, 13 GB (run in a scope capped at 16 GB) |
| `graph::entry_topic` | `graph::catalog::parse_entry` (topic; names and delivery settings stubbed) | 0–5 bytes | no panic | 4 min, 11 GB |
| `graph::entry_service` | the same (service; names stubbed) | 0–5 bytes | no panic | 3 min |
| `graph::entry_action` | the same (action) | 0–4 bytes | no panic | 3 min |
| `graph::entry_repeated_unknown` | the same (repeated-by, and an unknown kind) | 0–5 bytes | no panic; unknown kinds are skipped | 2.5 min |
| `graph::catalog_any` | `graph::catalog::Catalog::parse` (entries stubbed) | 4 bytes | the field walk and the duplicate-ID check never panic; an accepted catalog's entries iterate | 5 min, 14 GB (run in a scope capped at 16 GB) |
| `graph::app_data_any` | `graph::catalog::hash_from_app_data` (announce app data) | 0–18 bytes | a hash comes back only from `1 ‖ hash ‖ anything`, and is those 16 bytes | < 10 s |

### What they found

- **Firmware manifests were malleable** (`fw::manifest_any`). A format-1 manifest's Ed25519 signature covers
  the manifest as re-encoded, where the two reserved bytes 6–7 are 0, so a manifest with any other value there
  passed the signature check too: two byte strings for one signed manifest. Nothing reads those bytes, so it
  allowed no attack, but it would have the day they meant something. `Manifest::decode` now refuses nonzero
  reserved bytes, in both formats.

### Keeping a harness within memory
CBMC's memory, not its time, is what limits these proofs; one harness can take over 18 GB. What worked:

- **No symbolic length that sizes a copy or an allocation.** Fix the lengths per harness with const generics
  (`locator_round_trip::<4, 4>`) and write one harness per size.
- **Compare long arrays at one symbolic index**, not with `==`: `assert_eq!(a[i], b[i])` with any `i` covers
  every byte, while `a == b` on 64 bytes unrolls a 64-step `memcmp`.
- **Loops with a constant bound.** CBMC unrolls `for _ in 0..n` to the harness's bound even when a check above
  caps `n`; `for i in 0..MAX { if i == n { break } }` unrolls `MAX` times. `parse_locator` uses this form.
- **Split by case**: frame types in groups, one transport parameter at a time.
- **Prove a two-step property instead of a loop**: `frames_stop_after_error` checks the step after an error,
  not a whole stream.

"Status: ERROR" with "out of memory" in a Kani log is CBMC giving up, not a counterexample.

### What they don't cover

- **Inputs above the bounds.** The decoders have no loops over their input except the frame iterator, ACK
  ranges, transport parameters, locator entries and config entries, whose bounds are in the table; past the
  fixed fields every other decoder only slices an opaque tail, so a longer input takes the same paths. The
  loop-carrying ones are proved for a few iterations (e.g. five ACK ranges), not for a full MTU.
- **Cryptography.** Signature checks (Ed25519, LMS) and the config checksum are replaced by stubs that answer
  either way (`#[kani::stub]`), so the harness explores both outcomes; the algorithms themselves are tested
  against vectors and cross-checked (`tools/xcheck`), not proved here.
- **What the node does with a decoded packet** (state machines, timers): the decoders only.
- **Kani itself**: the proofs are as sound as Kani, CBMC and the Rust compiler front end they run on.

## Lean: the core arithmetic

Three small pieces of the core crate are translated to Lean 4 by [Charon and
Aeneas](https://github.com/AeneasVerif/aeneas) (safe Rust → a pure Lean function per Rust function, each
returning `ok` or failing where the Rust would panic) and proved against specifications written by hand.
Each proof covers every input and every state, by reasoning, not by enumeration. Where it calls
`bv_decide` (a SAT solver over bit vectors), Lean checks the solver's answer.

`KinNet/Code.lean` is the translation, regenerated from the current Rust by `scripts/lean-proofs.sh`;
the proofs are the other files. A `⦃ ⦄` statement holds only of a call that returns normally, so every
theorem also proves that the code doesn't panic (no overflow, no index out of bounds, no shift out of range)
under its stated conditions.

```sh
scripts/lean-proofs.sh      # regenerate Code.lean from the Rust, then `lake build` every proof
```

It needs `charon` and `aeneas` built from the Aeneas commit pinned in `lean/lakefile.lean` (the script
refuses a mismatch) and Lean through elan. The first run fetches Mathlib's cache and builds the Aeneas library
(about 10 minutes); after that, about 30 seconds. It fails if the translation fails, a proof breaks, or a proof
uses `sorry`.

| File | Code | What is proved |
|---|---|---|
| `SeqWindow.lean` | `node::arq::SeqWindow` (hop recovery's receive window over 16-bit wrapping sequence numbers) | `receive` reports a duplicate exactly when `seen` says the number was received; after `receive s`, `s` is seen unless it was more than 32 behind (then nothing changes); no other number in the window changes; `seen` and `acked` agree with one specification; a new window has seen nothing. For all 2^16 × 2^16 × 2^32 states. |
| `PacketNumber.lean` | `wire::packet::decode_packet_number` (RFC 9000 A.3) | A number below 2^62 within half a window of the expected one, sent with its low 1–4 bytes, decodes to itself, which makes it the unique such number; lengths 0 and above 4 are refused; no input panics. |
| `ReplayWindow.lean` | `session::ReplayWindow` (the session's anti-replay bitmap, any `WORDS`) | `check` says `Duplicate` exactly for numbers seen, `TooOld` exactly for numbers older than the window, `Ok` otherwise, so every unseen number inside the window is accepted; `mark pn` makes `pn` seen and changes nothing else but the numbers that leave the window; after `mark pn`, `check pn` is `Duplicate` (a number is accepted at most once). The clearing loop clears exactly the slots it moves past. |

To translate the code, two functions were rewritten in a form Aeneas accepts, with the same behaviour (their
unit tests are unchanged and pass):
- `decode_packet_number` uses `if`/`match` instead of `RangeInclusive::contains` and `Option::map_or`.
- `SeqWindow` became its own type, out of `arq::Peer`.

### What they don't cover

- **`mark` needs `check` first.** Marking a number older than the window would set the slot of a newer
  number, which would then be refused as a duplicate (a lost packet, not an accepted replay). The session calls
  `mark` only after `check` passed and the packet authenticated; `mark_spec` assumes it.
- **Packet numbers past 2^62** (the protocol's limit; sessions rekey long before) and a `ReplayWindow`
  whose size `64 × WORDS` doesn't fit in a `u64`.
- **How the session uses them.** `Session` itself (when it calls `check` and `mark`, the AEAD, key updates)
  is not translated; neither is the stream reassembly, which uses more of the standard library than this
  Aeneas version translates.
- **Packet-number length** (`packet_number_len`, the sender's side) is proved with Kani
  (`packet::packet_number_len_then_decode`), not here.
- **The tools**: the proofs are as sound as Charon's and Aeneas's translation and Lean's kernel.

## Boot-state flash records

The portable bootloader core proves that boot-state and mark decoders do not panic on arbitrary
flash bytes. Its state-update tests cut power at each byte of the alternate-sector write and trial
mark writes, then verify a usable slot is still selected.

```sh
cargo kani --manifest-path firmware/kinboot-core/Cargo.toml --harness proofs::record_decode_is_total
cargo kani --manifest-path firmware/kinboot-core/Cargo.toml --harness proofs::marks_decode_is_total
cargo kani -p kin-net -Z stubbing --harness fw::manifest_any
```
