# Identities, addresses and cryptography

## Identities

An identity is a 32-byte random seed, stored in a file with mode `0600`: `~/.config/kin/identity` for a user,
`/var/lib/kin/identity` for the system daemon. `kin id new` creates one. From the seed a node derives:

- an Ed25519 key pair, used to sign announces; the X25519 key used in handshakes is derived from it;
- an ML-KEM-768 key pair (FIPS 203), used in the hybrid handshake;
- an ML-DSA-65 key pair (FIPS 204), used to sign records in the DHT, area certificates and site records.

Microcontroller builds without the `pq` feature have only the Ed25519 and X25519 keys.

## Destinations and addresses

One identity can host several *destinations*, one per service name, for example `kin.files`, `kin.forward`,
`kin.web`, or an application's own name. A destination has a 16-byte address:

```text
name_hash = BLAKE2s("kin/name" ‖ service_name)[..8]
dsa_hash  = BLAKE2s("kin/dsa-hash/1" ‖ ml_dsa_65_pk)
pq_id     = BLAKE2s("kin/pq-id/1" ‖ ml_kem_768_pk ‖ dsa_hash)          (32 bytes)
address   = BLAKE2s("kin/dest/2" ‖ ed25519_pk ‖ pq_id ‖ name_hash)[..16]
```

This is a version-2 address. A version-1 address, used by nodes without post-quantum keys, omits `pq_id`:
`BLAKE2s("kin/dest" ‖ ed25519_pk ‖ name_hash)[..16]`.

The address is a commitment to the keys, so a node that receives an announce or handshake for an address can
check that the keys belong to it. Since the address depends only on keys and the service name, it stays the
same when the node changes networks or interfaces.

Including `pq_id` means a version-2 address is bound to the post-quantum keys by a hash rather than by an
Ed25519 signature. An attacker who can forge Ed25519 signatures still cannot attach different ML-KEM or ML-DSA
keys to an existing address.

## The handshake

The initiator already knows the responder's static key from its announce or a DHT lookup, so Kin uses the
Noise IK pattern, the same pattern WireGuard uses:

1. The initiator sends `e, es, s, ss`: its ephemeral key, then its static key encrypted, the transport
   parameters, the chosen suite and optional early data.
2. The responder replies with `e, ee, se`: its ephemeral key, the link ID it chose for the session, and its
   transport parameters.

After one round trip both sides share session keys and have authenticated each other. A passive observer
does not learn the initiator's identity.

### Suites

The suite byte is part of the handshake transcript, so it cannot be changed in transit. A responder refuses
suites it does not know.

| Suite | Key exchange | Initiator authentication | Data encryption |
|---|---|---|---|
| 0 | X25519 | X25519 | ChaCha20-Poly1305 |
| 2 | X25519 | X25519 | AES-256-GCM |
| 1 | X25519 + ML-KEM-768 | X25519 | ChaCha20-Poly1305 |
| 3 | X25519 + ML-KEM-768 | X25519 | AES-256-GCM |
| 5 | X25519 + ML-KEM-768 | X25519 + ML-KEM-768 | ChaCha20-Poly1305 |
| 7 | X25519 + ML-KEM-768 | X25519 + ML-KEM-768 | AES-256-GCM |

The initiator picks the suite. A node with the `pq` feature (all PC builds) uses a hybrid suite when the
destination supports it and the path allows it: a first-hop MTU of at least 1 280 bytes and a path rate of at
least 50 kbit/s, unless the destination requires post-quantum. It uses suite 5 or 7 when both sides have
`pq-auth` on (the default) and the larger response fits the first hop. AES-256-GCM is used when both sides
support it, otherwise ChaCha20-Poly1305. Microcontrollers without `pq` use suite 0 or 2.

Suites 1 and 3 protect the session keys against a future quantum computer, but an active attacker with one
could impersonate the initiator. Suites 5 and 7 also authenticate the initiator with ML-KEM.

The responder's ML-KEM public key (1 184 bytes) is not included in announces. An initiator fetches it once,
checks it against the address, and caches it.

There is no ephemeral ML-KEM key per session, which keeps the handshake small. As a result, recorded traffic
is protected against a future quantum computer only as long as the responder's seed stays secret.

### Early data

An initiator can put application data in its first handshake packet (`connect_early`, `kin ping <addr>
early`). The request and its reply then take one round trip. Early data has no forward secrecy and is open to
key-compromise impersonation, so it is off by default and meant for requests that are safe to repeat. It is
not sent in suites 5 and 7, where it would arrive before the initiator's ML-KEM key is proven.
Responders reject early data more than 10 seconds off their clock and filter replayed initiations.

### Hiding the destination

When the initiator knows the key of its first hop and the link MTU is large enough, it wraps the handshake in
an envelope encrypted to that hop. Someone watching that link sees that a handshake happened, but not the
destination address.

### Data packets

Each data packet carries a packet number, compressed to its low 1 to 4 bytes, and a 16-byte authentication
tag. The packet number is the AEAD nonce, so there are no separate nonce bytes. A sliding window rejects
replayed packets.

## Post-quantum protection outside the handshake

Signatures from ML-DSA are about 3.3 KB, too large for a 255-byte LoRa frame. Kin uses them only where size
allows.

- **Announces** carry an Ed25519 signature and a 32-byte token from a BLAKE2s hash chain. The end of the chain
  is published in the destination's signed `pq-dest` record. Producing a newer announce requires the next
  value of the chain, which an attacker who can only forge Ed25519 does not have. Checking one step takes
  0.3 µs on a desktop CPU and 45 µs on an ESP32-S3.
- **DHT records and area certificates** (`pq-dest`, `pq-area`) carry both an Ed25519 and an ML-DSA-65
  signature. A `pq-dest` record is 6 642 bytes. Verifying one takes 112 µs on a desktop CPU and 158 ms on an
  ESP32-S3.
- **Firmware images** (`.knfw`) are signed with both Ed25519 and LMS/HSS (RFC 8554). The LMS part verifies in
  about 21 ms on an ESP32-S3.

## `kin-crypto`

All primitives are implemented in `kin-crypto`, with no dependencies: BLAKE2s, SHA-256, SHA-512, SHA-3 and
SHAKE, ChaCha20-Poly1305, AES-256-GCM (portable, x86 AES-NI and VAES, ARMv8 crypto extensions), X25519, Ed25519,
CPace, ML-KEM-768, ML-DSA-44 and ML-DSA-65, and LMS/HSS.

The code avoids branches, table lookups and division on secret values. This is checked by review, not by a
tool. Each primitive is tested against RFC, Wycheproof and NIST ACVP vectors. `tools/xcheck/` compares the
output byte for byte against `libcrux` (HACL\*) and other implementations, and fuzzes the comparison.
