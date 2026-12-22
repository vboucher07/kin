# Handshake

A session starts with one round trip: the initiator sends a handshake initiation (wire.md §5.1) and the
destination answers with a response (§5.2). The handshake is Noise IK (Noise Protocol Framework, revision
34), with Kin's prologue and, in the post-quantum suites, an ML-KEM-768 encapsulation added.
The initiator already knows the destination's keys from its announce (routing.md §2).

## 1. Suites

The initiation's `suite` byte picks the key exchange and the cipher for data packets. The handshake
itself is always encrypted with ChaCha20-Poly1305.

| Suite | Key exchange | Data packets | Noise protocol name |
|---|---|---|---|
| 0 | X25519 | ChaCha20-Poly1305 | `Noise_IK_25519_ChaChaPoly_BLAKE2s` |
| 1 | X25519 + ML-KEM-768 | ChaCha20-Poly1305 | `Noise_IK_25519+MLKEM768_ChaChaPoly_BLAKE2s` |
| 2 | X25519 | AES-256-GCM | as suite 0 |
| 3 | X25519 + ML-KEM-768 | AES-256-GCM | as suite 1 |
| 5 | suite 1, and the initiator authenticated by ML-KEM too | ChaCha20-Poly1305 | `Noise_IK_25519+MLKEM768+MLKEMAUTH_ChaChaPoly_BLAKE2s` |
| 7 | suite 3, and the initiator authenticated by ML-KEM too | AES-256-GCM | as suite 5 |

A responder refuses (drops) a suite it doesn't know or doesn't accept. It never answers with another
suite: there is no downgrade. An initiator picks only suites the destination's announce advertises (cap
bits 0, 2 and 5). It MUST pick a post-quantum suite when the announce sets cap bit 3, and the responder then
refuses classical ones.

## 2. Keys

Each identity has an Ed25519 key pair made from its 32-byte seed. Its **static X25519 secret** is the
Ed25519 secret scalar: the first 32 bytes of `SHA-512(seed)`, clamped as RFC 7748 does. The matching
**static X25519 public key** is the Ed25519 public key converted to Montgomery form,
`u = (1 + y) / (1 − y) mod 2²⁵⁵ − 19`, where `y` is the Ed25519 point's y-coordinate. A key whose point
doesn't decode can't take part in a handshake. Vectors: `alice.x25519_secret`, `bob.x25519_public`.

The post-quantum suites also use the destination's **ML-KEM-768 key pair**, made from the seed with
`ML-KEM.KeyGen_internal(d, z)`, where `d ‖ z = derive(seed, "kin/mlkem768-v1", 64)` and
`derive(seed, label, n)` is `BLAKE2s(key = seed, label ‖ i (u32 LE))` for `i = 0, 1, …`, concatenated and cut
to `n` bytes. The initiator learns the destination's ML-KEM key from its key record (wire.md §7) and
checks the record's Ed25519 signature; for a version-2 address it also checks that the key hashes to the
address (routing.md §1), which a forged signature can't fake.

## 3. Messages

Both sides run Noise's symmetric state: a chaining key `ck`, a hash `h`, and a cipher key `k` with a
counter `n`. With `HASH = BLAKE2s`:

- `InitializeSymmetric(name)`: `h = name` padded with zeros to 32 bytes if shorter, else `HASH(name)`;
  `ck = h`; no key.
- `MixHash(x)`: `h = HASH(h ‖ x)`.
- `MixKey(x)`: `ck, k = HKDF(ck, x)`; `n = 0`.
- `EncryptAndHash(p)`: without a key `c = p`; otherwise `c = ChaCha20-Poly1305(k, nonce(n), ad = h, p)` and
  `n += 1`. Then `MixHash(c)`. `DecryptAndHash` is the reverse; a tag that fails aborts the handshake.
- `DH(a, B)`: X25519. A result of 32 zero bytes (a low-order key) aborts the handshake.

**Prologue**: `"kin/0" ‖ suite (1 byte) ‖ name hash (8) ‖ destination address (16)`. It binds the
version, the suite, the application and the clear-text destination of the initiation. Relays can't change
any of them without the handshake failing.

**Start** (both sides), with `rs` the responder's static X25519 public key:

```text
InitializeSymmetric(protocol name of the suite)
MixHash(prologue)
MixHash(rs)
MixHash(responder's ML-KEM encapsulation key, 1 184 bytes)    post-quantum suites only
```

**Message 1** (the tail of the initiation, after the suite byte), with `e` a fresh X25519 key pair:

| Step | Suites 0, 2 | Suites 1, 3 | Suites 5, 7 |
|---|---|---|---|
| `e`: send `e.public` (32), `MixHash(e.public)` | yes | yes | yes |
| `es`: `MixKey(DH(e, rs))` | yes | yes | yes |
| `ekem`: `(ct, ss) = Encaps(responder ek)`; send `ct` (1 088), `MixHash(ct)`, `MixKey(ss)` | | yes | yes |
| `s`: send `EncryptAndHash(s.public)` (32 + 16) | yes | yes | yes |
| `ss`: `MixKey(DH(s, rs))` | yes | yes | yes |
| `skem`: send `EncryptAndHash(initiator ek ‖ initiator dsa_hash)` (1 216 + 16) | | | yes |
| payload: send `EncryptAndHash(payload)` | yes | yes | yes |

**Message 2** (the tail of the response), with the responder's fresh ephemeral `e` and the initiator's
ephemeral `re` and static `rs_i`:

| Step | Suites 0–3 | Suites 5, 7 |
|---|---|---|
| `e`: send `e.public` (32), `MixHash(e.public)` | yes | yes |
| `ee`: `MixKey(DH(e, re))` | yes | yes |
| `se`: `MixKey(DH(e, rs_i))` | yes | yes |
| `ekem_i`: `(ct, ss) = Encaps(initiator ek)`; send `ct` (1 088), `MixHash(ct)`, `MixKey(ss)` | | yes |
| payload: send `EncryptAndHash(payload)` | yes | yes |

`Encaps` is FIPS 203's `ML-KEM.Encaps`. A responder refuses an initiator key that fails FIPS 203's input
check. In suites 5 and 7 the responder learns the initiator's post-quantum ID,
`BLAKE2s("kin/pq-id/1" ‖ initiator ek ‖ initiator dsa_hash)` (routing.md §1). That ID is proven only
when the initiator's first data packet decrypts, because only the holder of that ML-KEM key can make the
session keys.

The response's clear-text `label` (wire.md §5.2) MUST equal the initiator's own link ID; otherwise the
initiator drops it.

Lengths, with an `n`-byte payload: Noise message 1 is `32 + 48 + n + 16` bytes (suites 0, 2), `32 + 1088 + 48 + n + 16`
(1, 3), `32 + 1088 + 48 + 1232 + n + 16` (5, 7); message 2 is `32 + n + 16`, plus 1 088 in suites 5 and 7.
Vectors: `handshake.init`, `handshake.resp`.

## 4. Keys out

After message 2 both sides compute:

```text
k1, k2   = HKDF(ck, empty)             k1: initiator → responder, k2: responder → initiator
path_key = first output of HKDF(ck, "kin path")
```

`k1` and `k2` key the data packets (transport.md §1) with the suite's cipher. `path_key` is the secret that
re-routes and hole punching are authenticated with (routing.md §5). The final `h` is the **handshake hash**;
it is public to anyone who saw both messages, so nothing is keyed from it. Vectors:
`handshake.initiator_send_key`, `handshake.initiator_recv_key`, `handshake.path_key`, `handshake.hash`.

## 5. Payload: transport parameters

Each message's payload is a list of `(id varint, length varint, value)` entries filling the whole plaintext.
Integer values are one varint that fills the value exactly. Unknown IDs are skipped; a known ID twice is
malformed.

| ID | Parameter | Value |
|---|---|---|
| 0 | link ID (required) | 1–8 raw bytes: the sender's link ID, which the peer puts on every data packet to it |
| 1 | max packet size | largest packet the sender can receive |
| 2 | initial max data | session flow-control credit, bytes |
| 3 | initial max stream data | per-stream flow-control credit, bytes |
| 4 | max streams | how many bidirectional streams the peer may open |
| 5 | max streams, unidirectional | how many unidirectional streams the peer may open |
| 6 | hop recovery | varint 1 when a hop on the path recovers lost packets; omitted otherwise |
| 7 | early data (initiation only) | the initiator's Unix time in ms (u64 LE) ‖ one datagram for the application |
| 8 | early data accepted (response only) | empty |
| 9 | extensions | the extension numbers the sender supports, varints one after another; a last number cut short is ignored (transport.md §7) |
| `27 + 31·n` | reserved, never defined: sent now and then and skipped (transport.md §7.1) | any |

Parameters left out take the receiver's defaults. Vector: `handshake.payload_alice` (`00 04 a1a2a3a4`: link
ID `a1a2a3a4`).

## 6. Early data

An initiator may put one datagram in the initiation (parameter 7), so a request and its answer take one
round trip. Message 1's payload is already encrypted, but early data is replayable and forward-secret only
against the destination's static key, so a responder delivers it to the application only if:

- the destination advertises early data (cap bit 1), and the whole initiation is at most 1 280 bytes;
- the initiator's time is within 10 s of the responder's clock, and the responder has known the time for at
  least 10 s (its replay memory is empty after a restart);
- the same initiation hasn't been accepted in the last 10 s (a replay filter; when full, early data is
  refused).

It answers with parameter 8 when it delivered the datagram. Otherwise the initiator sends it again in the
session.

## 7. Retransmission and duplicates

An initiator retransmits the same initiation (the same ephemeral key) until a response arrives or it gives
up. A responder that gets an initiation with an ephemeral key it has already answered sends the stored
response again, without a new session. Neither message is acknowledged otherwise: the first data packet confirms the session.
