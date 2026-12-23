# Crates

The workspace is split so that the protocol core can be used on a microcontroller without any OS or
third-party code.

Every crate except `kintv` and `kin-ros2` is published on [crates.io](https://crates.io/search?q=kin-), with API
documentation on docs.rs (for example [docs.rs/kin-net](https://docs.rs/kin-net)). All of them share the
workspace version and are released together; [RELEASING.md](https://github.com/vboucher07/kin/blob/main/RELEASING.md)
describes how. A program that uses Kin depends on the highest crate it needs: `kin-std` on Linux, `kin-net`
(and a transport of its own) on a microcontroller.

| Crate | `no_std` | Outside dependencies | `unsafe` | Contents |
|---|---|---|---|---|
| `kin-crypto` | yes | none | only in the SIMD backends for AES-GCM and ChaCha20 | BLAKE2s, SHA-256, SHA-512, SHA-3 and SHAKE, ChaCha20-Poly1305, AES-256-GCM, X25519, Ed25519, CPace, ML-KEM-768, ML-DSA-44 and 65, LMS/HSS |
| `kin-net` | yes | none | forbidden | The protocol with no I/O: wire format, identities, announces, handshake, sessions, streams, congestion control, path table, relay labels, hop retransmission, areas, DHT, signed paths, firmware manifests, capability grants, mailbox requests, the graph's encodings and microcontroller graph node |
| `kin-std` | no | none | only in `sys/`, for OS calls (UDP batching, TUN, CAN, raw Ethernet, BLE, shared memory) | Clock, randomness, identity files, UDP, TCP, serial, stream, KISS, CAN, raw Ethernet and BLE interfaces, LAN discovery, pairing, the multi-threaded driver, the blocking `Endpoint` API, the daemon, the TUN bridge, the graph node and client |
| `kin-apps` | partly | `unicode-normalization`, `unicode-script`, `unicode-security` | forbidden | Internal (no stability guarantee). Application protocols: file transfer, forwarding, SOCKS5, video pipe, web pages (RWP), site records, names |
| `kin-web` | no | none | none | Internal (no stability guarantee). Resolving `kin://` hosts (aliases, DNS `_kin` records, site records, names) and fetching pages |
| `kin-cli` | no | none | none | The `kin` binary and the daemon |
| `kin-ros2` | no | `ros2-client`, `rustdds` and their dependencies | none | Not published. Bridges ROS 2 topics, services and actions to the graph ([ROS 2](../getting-started/ros2.md)) |
| `kintv` | no | `eframe`, `serde_json`, and libmpv at run time | only in the libmpv bindings | Not published. Desktop video player |

## `kin-net` has no I/O

`kin-net` does not open sockets, start threads or read the clock. The caller drives a `Node`:

1. pass it each received packet with the current time and the interface and peer it came from
   (`Node::handle_packet`);
2. ask when it next needs to run (`Node::poll_timeout`) and call `Node::handle_timeout` at that time;
3. take the packets it wants sent, each with its interface and peer (`Node::poll_transmit`);
4. take its events (`Node::poll_event`): new sessions, stream data, datagrams, closed sessions.

Because of this, the same code runs in the firmware (driven from Embassy tasks), in `kin-std` (driven by OS
threads), and in the simulators, which run thousands of nodes in one process with simulated loss, reordering,
churn and attackers, reproducibly and faster than real time. Kani and Aeneas also work on it directly.

## Features of `kin-net`

| Feature | Default | Enables |
|---|---|---|
| `alloc` | off (`std` turns it on) | Larger tables and buffers allocated at run time |
| `std` | off | `std::error::Error` implementations and helpers |
| `relay` | off | Forwarding for other nodes |
| `dht` | off | Boundary DHT node, locator records, `pq-dest` and `pq-area` records |
| `pq` | off | The hybrid suites and ML-DSA verification. On in PC builds; off for 128 KiB Cortex-M0+ endpoints. |
| `unstable` | off | Makes internal modules public for Kin's own crates, firmware, tests and tools. Not covered by semantic versioning: anything behind it can change in any release ([CONTRIBUTING.md](https://github.com/vboucher07/kin/blob/main/CONTRIBUTING.md#what-the-public-api-is)). |

## Using Kin from Rust

A Rust program on a PC depends on `kin-std`, and on `kin-net` for shared types.

- `Endpoint` starts the driver, or attaches to the local daemon if one is running. It registers destinations
  (`add_destination("my.app")`), opens sessions (`connect`, `connect_early`) and accepts incoming ones.
- `Connection` opens and accepts streams (which implement `Read` and `Write`), sends and receives datagrams and
  deadline messages, and gives the peer's keys (`peer_static`, `peer_pq`).
