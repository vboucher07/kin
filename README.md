<p align="center">
  <img src="docs/assets/banner.svg" alt="Kin" width="100%">
</p>

<p align="center">
  <a href="https://github.com/vboucher07/kin/actions/workflows/ci.yml"><img src="https://github.com/vboucher07/kin/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://crates.io/crates/kin-net"><img src="https://img.shields.io/crates/v/kin-net.svg" alt="crates.io"></a>
  <a href="https://docs.rs/kin-net"><img src="https://img.shields.io/docsrs/kin-net" alt="docs.rs"></a>
  <a href="#license"><img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg" alt="License: MIT OR Apache-2.0"></a>
</p>

<p align="center">
  <a href="https://vboucher07.github.io/kin/">Website</a> ·
  <a href="https://vboucher07.github.io/kin/book/">The Kin book</a> ·
  <a href="docs/spec/README.md">Specification</a> ·
  <a href="https://docs.rs/kin-net">API docs</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

Kin is a network protocol and a Rust implementation of it. A node's address is a hash of its public keys, not
an IP address. Every session is end-to-end encrypted and authenticated. Relays forward packets by a short label
and never hold session keys. The same core library runs on Linux, macOS, Windows, FreeBSD and microcontrollers,
over UDP, TCP, serial and RS-485, CAN, raw Ethernet, Bluetooth LE, LoRa and packet radio.

<p align="center">
  <img src="docs/assets/session.svg" alt="A session from node A to node B through two relays: the relays swap labels and never see the session keys." width="100%">
</p>

| | |
|---|---|
| Addresses from keys | No DNS, certificate authority or fixed IP. A session keeps going when a node changes network. |
| Post-quantum by default | Hybrid X25519 + ML-KEM-768 handshake on PCs, ML-DSA-signed records, LMS-signed firmware. |
| Relays without keys | Relays swap a 4-byte label and forward. A failed relay is routed around without a new handshake. |
| Any link | UDP, TCP, serial, RS-485, CAN, raw Ethernet, Bluetooth LE, LoRa and KISS radio modems, down to 40 bit/s, with multipath and per-hop retransmission. |
| Runs on microcontrollers | The `no_std` core fits in about 117 KiB of flash and 25 KiB of RAM on a Cortex-M0+. |
| Existing programs work | `kin tun` gives every node an IPv6 address derived from its key, so `ssh` and `curl` run over Kin. |
| Checked by machine | Tamarin models of the handshake, Kani proofs for every network decoder, Lean proofs of the replay window. |

Kin started as a Rust reimplementation of the ideas in [Reticulum](https://reticulum.network/). It is not
wire-compatible with Reticulum.

## Status

1.0.0 freezes the core wire format (addresses, announces, the handshake, the transport, relaying and link
framing) and the public Rust API of `kin-crypto`, `kin-net` and `kin-std`: from 1.0.0 on, a change that
breaks them needs a new major version. Releases before 1.0.0 (0.x) could change them between minor versions.

Some newer parts stay experimental and can change in a 1.x minor version: areas and the DHT, hidden
destinations, pairing, firmware updates, the graph, global names, offline grants, the mailbox, `kin tun`'s
datagram format and the application services. The full list is in
[the specification](docs/spec/README.md#3-stability). Stable does not mean audited.

The cryptography in `kin-crypto` is written for this project and has not been audited by a third party. Parts
of the protocol are machine-checked (see [Verification](#verification)), but that does not replace an audit.
Do not use Kin where a security bug would cause serious harm. See [SECURITY.md](SECURITY.md).

## Installing

The `kin` command is in the `kin-cli` crate. Requires Rust 1.89 or later.

```sh
cargo install kin-cli --locked
```

From a clone of this repository:

```sh
cargo build --release -p kin-cli        # target/release/kin
cargo install --path crates/kin-cli     # or install it into ~/.cargo/bin
```

Each [GitHub release](https://github.com/vboucher07/kin/releases) also attaches `kin` binaries for Linux
(`x86_64`, `aarch64`, `armv7` and `riscv64`, static musl), macOS (`aarch64` and `x86_64`), Windows (`x86_64`,
`.zip`) and FreeBSD (`x86_64`), plus ready-to-flash firmware images for the supported boards.

To use Kin from your own program, add the crate you need (see [Crates](#crates)), for example:

```sh
cargo add kin-std          # Kin on Linux, macOS, Windows and FreeBSD: interfaces, daemon, blocking Endpoint API
cargo add kin-net          # the protocol only, no I/O, no_std
```

The protocol core and crypto also build for `no_std` targets:

```sh
cargo build -p kin-crypto -p kin-net --target thumbv6m-none-eabi
```

## Quick start

On two machines on the same LAN:

```sh
# machine A
kin id new
kin listen --dir ./inbox        # prints the kin.files address

# machine B
kin id new
kin peers                       # lists destinations heard on the LAN
kin ping <address>
kin msg <address> "hello"
kin send <address> ./file.tar
```

Machines find each other with UDP broadcast and a multicast beacon on UDP port 4244. Data uses UDP port 4243.
If the network blocks broadcast, pass `--peer <ip>:4243`.

To use existing programs over Kin on Linux, run `sudo kin tun` on both machines. Each node gets an IPv6
address in `fd00::/8` derived from its Kin address (`kin tun addr` prints it), and `ssh`, `curl` and similar
work over it.

For a permanent setup (a system daemon, relays, links over the internet, NAT traversal), see
[A home network](docs/book/src/getting-started/home-network.md).

## Performance

Measured with [`tools/netcmp`](tools/netcmp/README.md) between two network namespaces on one 6-core Linux
machine (Kin 1.0.0):

| | Kin | TCP + TLS 1.3 | QUIC (quinn) | WireGuard + TCP |
|---|---:|---:|---:|---:|
| 1 Gbit/s link | 117.2 MB/s | 119.3 MB/s | 116.1 MB/s | 114.4 MB/s |
| CPU time at 1 Gbit/s, both ends | 1.28 s/GB ¹ (file: 1.63) | 0.45 s/GB | 2.09 s/GB | ~10 s/GB |
| 100 Mbit/s, 40 ms, 5 % loss | 8.70 MB/s | 0.18 MB/s | 8.46 MB/s | 0.13 MB/s |
| No link limit, one connection | 2 326 MB/s | 4 626 MB/s | 1 013 MB/s | 696 MB/s |
| Request and reply, 40 ms RTT, cold | 122 ms ² | ~121 ms | ~82 ms | ~80 ms |

¹ Transport only (`kin-mem`: constant in-memory buffer, discarded on arrival — the same work `netcmp`
does for TLS and QUIC, leaving out file I/O). End-to-end file transfer (`kin send` to `kin listen`,
which also reads and writes the 1 GB file on tmpfs) is 1.63 s/GB. WireGuard's number counts whole-host
CPU including kernel `wg-crypt` threads.

² First contact: the initiator fetches the destination's ML-KEM key (one round trip) before the hybrid
post-quantum handshake. The other values are each protocol's connect time plus one round trip.

The full table, the conditions, and how to reproduce it are in
[Comparison with other protocols](docs/book/src/comparison.md).

## How it works

**Addresses.** Each node has a 32-byte secret seed. From it the node derives an Ed25519 key (X25519 is derived
from that), an ML-KEM-768 key and an ML-DSA-65 key. A node hosts one or more *destinations*, one per service
(`kin.files`, `kin.web`, ...). A destination's address is the first 16 bytes of
`BLAKE2s("kin/dest/2" ‖ ed25519_pk ‖ pq_id ‖ name_hash)`, where `pq_id` commits to the two post-quantum keys.
The address does not change when the node moves between networks.

**Announces.** A destination makes itself reachable by sending a signed announce (182 bytes with no app data).
Nodes that relay it add hop count, cost and the slowest link rate along the way, and keep the best path for
each destination. Routes prefer faster links over fewer hops.

**Handshake.** Sessions use the Noise IK pattern: one round trip, and the initiator's identity is encrypted. On
PCs the key exchange is hybrid X25519 + ML-KEM-768, and the initiator is also authenticated with ML-KEM
(suites 5 and 7). Microcontrollers use classical X25519 (suites 0 and 2). Data is encrypted with AES-256-GCM
or ChaCha20-Poly1305. With the classical and plain hybrid suites, a request can be carried in the first
handshake packet (0-RTT). This is opt-in because early data has weaker guarantees.

**Relaying.** During the handshake each relay assigns the session a label (4 bytes, 1 byte on small
endpoints). After that, a relay forwards a data packet by swapping its label; it does not decrypt anything.
When a relay disappears, the endpoints detect it and move the session to another path with an authenticated
re-route message, without a new handshake. The same mechanism handles an endpoint changing its IP address.

**Transport.** Inside a session there are multiplexed reliable streams, unreliable datagrams, and messages
with deadlines (used for live video). Congestion control is BBR, or NewReno on slow links. A session can use
two paths at once. On lossy radio hops, per-hop retransmission (`arq=on`) can be turned on. Timers scale with
the link rate, down to 40 bit/s.

**Larger networks.** Announces flood only within an *area*. Area boundaries run a Kademlia DHT that maps
destination addresses to areas, and forward handshakes between areas over a backbone. Optional hierarchical
location numbers and signed path segments extend this further; those have only been tested in a simulator
(100 000 areas).

**Names.** Destinations can be given local aliases, signed site records, and global names granted down from a
threshold-signed root list, with each zone keeping an append-only log. The real root list does not exist yet.

The [Kin book](https://vboucher07.github.io/kin/book/) describes each of these in detail, and [docs/spec/](docs/spec/README.md)
specifies the wire format.

## Crates

All crates except `kintv` and `kin-ros2` are published on crates.io, with API documentation on docs.rs. They share one
version number and are released together.

| Crate | Description |
|---|---|
| [`kin-crypto`](crates/kin-crypto) [crates.io](https://crates.io/crates/kin-crypto) [docs](https://docs.rs/kin-crypto) | Cryptographic primitives: BLAKE2s, SHA-2, SHA-3, ChaCha20-Poly1305, AES-256-GCM, X25519, Ed25519, CPace, ML-KEM-768, ML-DSA, LMS/HSS. `no_std`. |
| [`kin-net`](crates/kin-net) [crates.io](https://crates.io/crates/kin-net) [docs](https://docs.rs/kin-net) | The protocol, as a state machine with no I/O: wire format, handshake, sessions, streams, routing, relaying, areas, DHT. `no_std`, no `unsafe`. |
| [`kin-std`](crates/kin-std) [crates.io](https://crates.io/crates/kin-std) [docs](https://docs.rs/kin-std) | Runs `kin-net` on an OS: UDP, TCP, serial, CAN, raw Ethernet, KISS and BLE interfaces, the multi-threaded driver, the daemon, the TUN device, and a blocking API. |
| [`kin-apps`](crates/kin-apps) [crates.io](https://crates.io/crates/kin-apps) [docs](https://docs.rs/kin-apps) | Internal, used by `kin-cli`; no stability guarantee. Application protocols: file transfer, port forwarding, SOCKS5, video pipe, web pages, names. |
| [`kin-web`](crates/kin-web) [crates.io](https://crates.io/crates/kin-web) [docs](https://docs.rs/kin-web) | Internal, used by `kin-cli`; no stability guarantee. Client side of `kin://` URLs: resolving names and site records, fetching pages. |
| [`kin-cli`](crates/kin-cli) [crates.io](https://crates.io/crates/kin-cli) [docs](https://docs.rs/kin-cli) | The `kin` command and daemon. |
| [`kin-ros2`](crates/kin-ros2) | [ROS 2 bridge](docs/book/src/getting-started/ros2.md) for graph topics, services and actions. |
| [`kintv`](crates/kintv) | A desktop video player for files and live streams served over Kin. Optional; needs libmpv. |

`kin-apps` depends on three Unicode crates for name handling and `kintv` on `eframe` and `serde_json`.
`kin-ros2` uses `ros2-client` and RustDDS. The other
crates have no dependencies outside this workspace.

## Where it runs

**Linux, macOS, Windows and FreeBSD.** The `kin` command, daemon, TUN bridge and blocking Rust API (`kin-std`)
build for all four OSes, with release binaries for each:

| Platform | Architectures | How it is tested |
|---|---|---|
| Linux (static musl) | `x86_64`, `aarch64` | Real hardware and natively in CI |
| Linux (static musl) | `armv7`, `riscv64` | Full test suite under QEMU in CI |
| macOS | `aarch64`, `x86_64` | `aarch64` natively in CI; `x86_64` cross-built and checked in CI |
| Windows | `x86_64` | Natively in CI (`kin tun` uses `wintun.dll`, not yet tested on a live adapter in CI) |
| FreeBSD | `x86_64` | FreeBSD 14.2 VM in CI |

**Microcontrollers.** Firmware is in [`firmware/`](firmware/README.md), one Cargo workspace per board, with
ready-to-flash images attached to each release. The endpoint build of `kin-net` for a Cortex-M0+ is about
117 KiB of flash and 25 KiB of RAM.

| Board | Target | Links | How it is tested |
|---|---|---|---|
| RP2040 (Raspberry Pi Pico) | `thumbv6m-none-eabi` | USB, two UARTs | Real hardware and built in CI |
| Heltec WiFi LoRa 32 V3 (ESP32-S3 + SX1262) | `xtensa-esp32s3-none-elf` | USB, LoRa, Wi-Fi, BLE, signed OTA | Real hardware and built in CI |
| Seeed XIAO ESP32-C6 | `riscv32imac-unknown-none-elf` | USB-Serial-JTAG, Wi-Fi | Real hardware and built in CI |
| RP2350 (Raspberry Pi Pico 2) | `thumbv8m.main-none-eabihf` | USB, two UARTs | Built in CI; not yet tested on a board |
| nRF52840 (RAK4631 WisBlock) | `thumbv7em-none-eabihf` | USB, SX1262 LoRa, BLE | Built in CI; not yet tested on a board |

## Verification

- The handshake (classical and hybrid), device pairing and announce chains are modeled in Tamarin:
  [docs/model/](docs/model/README.md).
- Every decoder of network input in `kin-net` has a Kani proof that it cannot panic and that it round-trips,
  up to a size bound (73 harnesses): [docs/proofs/](docs/proofs/README.md). The application-level formats in
  `kin-apps` (site records, names) are fuzzed instead.
- The replay window, packet-number decoding and the hop retransmission window are proved in Lean 4 for all
  inputs, from a translation of the Rust code.
- The crypto is tested against RFC, Wycheproof and NIST ACVP vectors, and compared against `libcrux` and other
  implementations in [`tools/xcheck/`](tools/xcheck). `fuzz/` has twelve `cargo-fuzz` targets.
- [docs/spec/check.py](docs/spec/check.py) is a second implementation, in Python, written from the
  specification; it reproduces the spec's test vectors.

What these cover and what they do not is in [Security model](docs/book/src/security/model-and-proofs.md).

## Contributing

Changes go through issues and pull requests; see [CONTRIBUTING.md](CONTRIBUTING.md). Releases follow
[Semantic Versioning](https://semver.org/) and are listed in [CHANGELOG.md](CHANGELOG.md).

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in Kin, as defined
in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
