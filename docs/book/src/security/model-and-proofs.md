# Security model and verification

The cryptography and the protocol are implemented in this repository, without outside libraries. Nobody outside
the project has audited them. This chapter describes what is checked, how, and what is not.

## Threat model

The protocol is designed for an attacker who controls the network: it can read, drop, delay, modify, replay and
inject packets on any link, and can run its own nodes and relays. Against that attacker, Kin aims for:

- confidentiality and integrity of session data;
- mutual authentication of the two endpoints of a session;
- forward secrecy: a stolen identity seed does not decrypt past sessions;
- hiding the initiator's identity from passive observers;
- relays that cannot read or modify the traffic they forward.

The hybrid suites also consider an attacker with a quantum computer, who can compute discrete logarithms of any
X25519 or Ed25519 key it has seen, now or later.

Out of scope: anonymity against an observer who sees several links (Kin does not pad or onion-route traffic),
denial of service by an attacker with more bandwidth than the link, and side channels other than timing.

## Protocol models (Tamarin)

[`docs/model/`](../../../model/README.md) has four models for the
[Tamarin prover](https://tamarin-prover.com/), written from the implementation's messages and key schedule.

| Model | Covers | Proved |
|---|---|---|
| `ik_classical.spthy` | Noise IK, suites 0 and 2; early data; the replay filter; re-routes | Session-key secrecy and forward secrecy, mutual injective agreement, no key-compromise impersonation of the responder, initiator identity hidden from passive observers, secrecy and authenticity of re-routes |
| `ik_hybrid.spthy` | Suites 1 and 3, and 5 and 7 with `-D=PQAUTH`, against a quantum attacker | Session-key secrecy, initiator agreement and identity hiding against a quantum attacker; with 5 and 7, mutual authentication and responder key secrecy as well |
| `pair_cpace.spthy` | Pairing a device with an 8-digit code (CPace) | Secrecy of the network key and session key, mutual agreement, authentication of the key and device identity. The proof depends on rejecting the all-zero shared point. |
| `announce_chain.spthy` | Hash-chain tokens in announces, against an attacker who can forge Ed25519 | An accepted token was released by the destination; a node holding a checkpoint cannot be given a forged newer announce. The first announce from an unknown destination is trusted on first use. |

The models also state the known limits, as lemmas showing that an attack trace exists:

- Early data is not forward-secret and is open to key-compromise impersonation.
- With suites 1 and 3, an active quantum attacker can impersonate an initiator to a responder.
- There is no per-session ML-KEM key, so a recorded session stays protected against a future quantum computer
  only while the responder's seed stays secret.

Building the classical model found a bug. Re-routes were authenticated with a key derived from the handshake
hash, which a passive observer can compute; Tamarin found an attack in seconds that let such an observer move a
session onto a path of their choice. The key is now derived from the Noise chaining key.

## Decoder proofs (Kani)

Every parser of network input in `kin-net` has a [Kani](https://model-checking.github.io/kani/) harness
(73 in `crates/kin-net/src/proofs/`, listed in [`docs/proofs/README.md`](../../../proofs/README.md)). For every
input up to the harness's size bound, Kani checks that the parser does not panic (no out-of-bounds access,
overflow or failed `unwrap`), and that an accepted input encodes back to the same bytes or to a canonical form
that parses the same way.

Covered: varints, packet headers, every packet type, frames and ACK ranges, transport parameters, packet number
decoding, announces, area certificates and location grants, DHT envelopes and locators, `pq-dest` and `pq-area`
records, firmware manifests and board configuration, capability grants, mailbox requests, and the graph's
encodings, control messages, catalogs, service calls and site-time replies.

These proofs found that firmware manifests accepted any value in two reserved bytes, so two different manifests
could carry the same valid signature. The decoder now requires them to be zero.

Decoders in `kin-apps` (site records, name grants and logs) are not covered by Kani; they are fuzzed.

## Arithmetic proofs (Lean 4)

Three pieces of `kin-net` are translated to Lean 4 with Charon and Aeneas, and proved for all inputs and states,
without bounds. `scripts/lean-proofs.sh` regenerates the translation and checks the proofs.

- `ReplayWindow` (`session.rs`): a packet number is accepted at most once, every unseen number inside the
  window is accepted, older numbers are rejected, and moving the window clears exactly the slots that leave it.
- `decode_packet_number` (`wire/packet.rs`, RFC 9000 appendix A.3): any packet number below 2^62 and within
  half a window of the expected one decodes to itself; lengths of 0 or more than 4 are rejected.
- `SeqWindow` (`node/arq.rs`): the per-hop retransmission window over 16-bit wrapping sequence numbers.

## Cryptography tests

- Every primitive in `kin-crypto` is tested against RFC test vectors, Wycheproof (AES-GCM, ChaCha20-Poly1305,
  X25519, Ed25519) and NIST ACVP vectors (ML-KEM, ML-DSA).
- `tools/xcheck/`, a separate workspace so that `kin-crypto` keeps no dependencies, compares AES-256-GCM (all
  backends), SHA-2, SHA-3, ML-KEM-768, ML-DSA-44 and 65, and LMS/HSS byte for byte against `libcrux` (HACL\*),
  `aes-gcm` and `hbs-lms`, and fuzzes each comparison.
- `fuzz/` has twelve `cargo-fuzz` targets: packets, frames, transport state, a whole node, config files, DHT
  messages, pairing, records, names, capability grants, mailbox requests and graph messages.
- Stress tests (`crates/kin-net/tests/stress_mesh.rs`, `stress_node.rs`, `crates/kin-std/tests/stress_endpoint.rs`)
  cover malformed input, floods of handshakes, announces and path requests, 40 % loss, bit flips, long runs,
  flapping relays and abusive TCP clients. The slow ones run with `--include-ignored`.

## Not verified

- The crypto code itself is not formally verified. Constant-time behavior is a coding rule (no branches, table
  lookups or division on secrets), checked by review, not by a tool or by measurement.
- The node's state machines (sessions, routing, timers) are covered by tests, simulation and fuzzing, not by
  proofs.
- The Tamarin models are written by hand from the code. A difference between model and code would not be caught
  automatically, although the spec's test vectors tie the code to the documented key schedule.

## Reporting a vulnerability

See [SECURITY.md](https://github.com/vboucher07/kin/blob/main/SECURITY.md).
