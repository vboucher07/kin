# Changelog

All notable changes to Kin are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). In 0.x, a breaking change (including any change
to the wire format) is a new minor version; see [CONTRIBUTING.md](CONTRIBUTING.md#versioning).

## [Unreleased]

First public release.

### Protocol

- Addresses derived from a destination's Ed25519 key, post-quantum keys and service name (version 2), or from
  the Ed25519 key and service name alone (version 1).
- Noise IK handshake. Suites: X25519 (0, 2), hybrid X25519 + ML-KEM-768 (1, 3), and hybrid with the initiator
  also authenticated by ML-KEM (5, 7, the default on PCs). Data encrypted with ChaCha20-Poly1305 or
  AES-256-GCM.
- Optional early data in the first handshake packet (suites 0 to 3).
- Handshake wrapped in an envelope to the first hop, so the destination is hidden on the first link.
- Announces with hop count, cost and path rate; 32-byte hash-chain tokens on version-2 announces.
- Sessions with streams, datagrams and messages with deadlines and urgency; BBR congestion control, NewReno on
  slow links.
- Label-switched relaying; path repair after a relay failure and endpoint address changes, both without a new
  handshake; NAT hole punching; multipath over two links or two relayed routes.
- Per-hop retransmission (`arq=on`) for lossy links; timers scaled to the link rate down to 40 bit/s.
- Areas, boundaries and a Kademlia DHT for networks of many areas; hierarchical location numbers and signed path
  segments.
- Area certificates and DHT records signed with Ed25519 and ML-DSA-65.
- Global names: grants, zone logs, a threshold-signed root list, recovery keys, claims by DNS or phone number,
  `tel` zones and emergency lookup.

### Implementation

- `kin-crypto`: all primitives, with no dependencies.
- `kin-net`: the protocol as a `no_std` state machine with no I/O and no `unsafe`.
- `kin-std`: UDP (with Linux GSO and GRO), TCP, serial and Bluetooth LE interfaces, LAN discovery, network keys,
  the multi-threaded driver, the daemon, and the IPv6 TUN bridge.
- `kin-apps`, `kin-web`, `kin-cli`: file transfer, messages, ping, `kin trace`, device pairing with CPace, port
  forwarding, a SOCKS5 proxy, live video (`kin pipe`), HTTP and native web pages over `kin://`, `kin dump`.
- `kintv`: a desktop video player.
- Firmware for the RP2040, Heltec WiFi LoRa 32 V3 (with the `kinboot` A/B bootloader and signed updates) and
  Seeed XIAO ESP32-C6.

### Documentation and verification

- Protocol specification in `docs/spec/`, with test vectors and a Python implementation that reproduces them.
- Tamarin models of the handshake, the hybrid suites, pairing and announce chains.
- Kani proofs for the 40 decoders of network input in `kin-net`.
- Lean 4 proofs of the replay window, packet number decoding and the hop retransmission window.
- Differential tests of `kin-crypto` against `libcrux` and other implementations.

[Unreleased]: https://github.com/vboucher07/kin/commits/main
