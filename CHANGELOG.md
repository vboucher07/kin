# Changelog

All notable changes to Kin are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). From 1.0.0 on, a breaking change (including any
change to the frozen wire format) is a new major version; see [CONTRIBUTING.md](CONTRIBUTING.md#versioning).

## [Unreleased]

### Fixed

- `kin --help` gave `kin tun`'s default MTU as 1280; it is 1377. `kin tun`'s usage message said `rtr tun`
  (#224).

## [1.0.0] - 2026-12-23

### Added

- Nodes send reserved values now and then (`docs/spec/transport.md` §7.1), so that receivers keep
  ignoring unknown ones: a reserved transport parameter (`27 + 31·n`) in about half the handshakes,
  and a reserved hop packet after about one liveness probe in eight, only on interfaces of at least
  1 Mbit/s. `NodeConfig::grease` turns it off. Older nodes already skip both (#204).
- Transport parameter 9, `extensions` (`docs/spec/transport.md` §7): the list of extensions a node
  supports. A new frame type, or key update, is sent only to a peer that lists it, so later versions can
  add them without breaking 1.0 nodes. 1.0.0 defines none and sends an empty list (not written at
  all). `TransportParams::extensions` and `supports` (#202).

- Store encrypted messages for sleeping devices with the optional daemon mailbox,
  deposit grants, per-sender quotas and acknowledged pickup via `kin mail`.

- Issue, narrow and inspect signed offline grants with `kin token`. Protect named
  TCP and UDP forwards with a trusted issuer and signed revocation snapshots.
  Existing allow-file listeners keep their original protocol.
- Bridge ROS 2 topics, services and actions in either direction with `kin-ros2`. The bridge
  reads ROS interface files at startup. See the book for a microcontroller example (#137).
- Graph tools (`docs/spec/graph.md` §13): `kin graph`, `kin topic echo|hz|bw|pub`,
  `kin call`, `kin action send` and `kin bag record|play|info`. Values are decoded with the
  schemas in the nodes' catalogs (or `--types FILE`) and written as text
  (`Schema::parse_text`, the inverse of `Value`'s `Display`; omitted fields are zero).
  `kin topic echo --watch` serves a topic's latest values as a `kin.web` live page.
  Book chapter "The graph from the command line".
- A graph node for microcontrollers (`docs/spec/graph.md` §15.1): `kin_net::graph::mcu::McuGraph`
  serves the catalog, subscriptions (unsealed topics, rate, deadline, urgency, "latest
  only") and service calls from fixed tables, without a heap. The ESP32-C6 firmware
  publishes the chip's temperature and serves `kin/time` with it. Example `graph_latency`
  measures how old a topic's values are on arrival.
- Site time (`docs/spec/graph.md` §11): `SiteClock` estimates the offset to a site's time
  source (the `kin/time` service) from the lowest-round-trip of 8 calls and keeps it within
  an error budget, allowing 100 ppm of drift; it never changes the system clock.
  `GraphNode::serve_time` serves it, and `GraphNode::set_clock` stamps a node's values in
  site time. `kin_net::graph::time` has the service's types and the estimate. Example
  `graph_time`.
- Graph services and actions (`docs/spec/graph.md` §10): each call is a bidirectional stream
  of its own in the session. `GraphNode::serve_service` and `serve_action` (with
  `ActionTask` for feedback and cancelling) on the node; `GraphClient::call`, `send_goal`,
  `action_result` and `cancel_action` on the client; `action_feedback` reads feedback
  values. The node keeps the outcomes of each action's last 64 finished tasks.
  `kin_net::graph::service` encodes and reads requests and replies without allocating.
- The graph's local path (`docs/spec/graph.md` §9): a subscriber on the same machine as
  the graph node gets its values over a Unix socket instead of its session, and values over
  16 KiB in shared memory (sealed `memfd` buffers) that it reads in place. Linux only;
  `KIN_GRAPH_LOCAL=0` turns it off. `Publisher::loan` and `publish_loan` publish without a
  copy; `GraphClient::is_local` and `connect_network`. Control messages `LOCAL_GET` (10) and
  `LOCAL` (11). Values can be up to 32 MiB; one larger than a session carries
  (`MAX_SESSION_VALUE`, under 4 MiB) goes only on the local path, and a subscriber in a
  session is refused with the new reason 6 (`TOO_LARGE`). Example `graph_frames`.
- Graph topics by broadcast (`docs/spec/graph.md` §8.3): on links where every node hears
  every frame (LAN UDP, CAN, raw Ethernet, KISS, RS-485 multidrop), a sealed "latest only"
  topic is sent once per value to the topic's group address, and subscribers that hear it
  stop getting it in their sessions; they go back to their sessions if the broadcasts stop.
  `Endpoint::join_group`, `send_group` and `GroupReceiver` carry link-local group values
  (hop sub-kind 6, `wire.md` §9); `Connection::path_iface` says which interface a session
  uses.
- Graph repeaters (`docs/spec/graph.md` §8.4): `GraphNode::repeat` subscribes to a
  sealed topic at its publisher and passes the values on unchanged, keeping their history,
  without ever holding the topic's keys. Subscribers of a repeater get the keys from the
  publisher (`SUBSCRIBE` `mode` 2), which `GraphClient` does on its own; `SUBSCRIBED` gains
  `origin`. Microcontroller builds of `kin-net` now have group values too (fixed tables).
- Daemon protocol: ops 21–25 (join, leave and send group values, `group capable`, a
  connection's interface) and the `GROUP` frame, so apps behind `kin daemon` get graph
  topics by broadcast too. Older clients and daemons keep working (no version change).
- Sealed graph topics (`docs/spec/graph.md` §8.2): a topic with `seal` 1 is encrypted once
  per value under a topic key that subscribers get inside their sessions, so the same bytes
  can go to every subscriber; `seal` 2 also signs each value. `Publisher::new_epoch` replaces
  the key for the current subscribers only, and a new epoch starts on its own every 2^32
  values. `kin_net::graph::sealed` is `no_std`.
- Typed messages for the graph (`docs/spec/graph.md` §3): a schema language with bounded
  strings, byte strings and sequences, type hashes over a canonical form, and a compact
  encoding. Rust code generated from a schema is `no_std` and reads strings, bytes and
  sequences in place (`kin_net::graph::codec`); `kin_apps::types` parses schemas, decodes
  values without generated code and imports ROS 2 `.msg` files. `kin types` checks schemas,
  generates code, decodes values and converts `.msg` files. Test vectors are in
  `docs/spec/graph-vectors.txt`.
- Graph nodes and catalogs (`docs/spec/graph.md` §4–§6): a node's `kin.graph` destination
  announces the hash of its catalog (its topics, services and actions), and serves the catalog
  over a session's control stream, saying when it changes. `kin_net::graph::catalog` and
  `control` are `no_std`; `kin_std::graph` has `GraphNode`, `GraphClient` and a
  `CatalogCache` kept by hash. Topic patterns (`*`, `**`) match without backtracking.
- Publishing and subscribing to graph topics over sessions (`docs/spec/graph.md` §6–§7):
  `GraphNode::publisher` publishes a topic's values, `GraphClient::subscribe` and `recv`
  receive them, with the delivery settings a subscriber asks for and the node grants
  (every value in order or latest only, deadline, urgency, rate, history, lifespan). A
  subscriber that falls behind on an "every value" topic is dropped with a reason instead of
  slowing the publisher, and its values still queued are discarded. Example:
  `graph_pingpong` measures latency and CPU per value.
- `Connection::try_send_tagged_message` and `discard_queued_messages`: take back messages
  that are still queued, by tag.
- "Latest only" messages: `Connection::send_latest_message` replaces earlier messages with the
  same key that aren't delivered yet; the transport resets them with the new code 3
  (superseded, `transport.md` §3). Daemon protocol version 4 carries the key.
- Site records list a site's graph nodes with their roles, its time source and the hash of
  its type bundle (`graph`, `time` and `types` lines for `kin site sign`;
  `kin types bundle`). Book: "The graph: typed topics".

- Book: running Kin through web proxies and firewalls over WebSocket and HTTPS, with a
  `stream` interface, websocat and a web server.

- `stream` interfaces: Kin's serial framing over a command's stdin and stdout
  (`iface far stream -- ssh far.example.org kin link /run/kin/link.sock`), a Unix socket to
  connect to (`connect=PATH`) or one to listen on (`listen=PATH`, each connection a peer).
  Commands are restarted and sockets reconnected when they end.
- `kin link SOCKET`: joins stdin and stdout to a `stream` interface's `listen=` socket.
- `kiss` interfaces: Kin over packet radio TNCs and software modems such as Direwolf, on a
  serial port or TCP (`iface vhf kiss connect=127.0.0.1:8001`), one or several stations per
  channel. The KISS codec (`kin_net::wire::kiss`) is `no_std`.
- `ethernet` interfaces (Linux): Kin directly in Ethernet frames with its own EtherType, so
  machines on one switch or cable talk without any IP configuration (`iface lan ethernet
  dev=eth0`, needs `CAP_NET_RAW`).
- Multi-drop serial lines (RS-485): `node=` on `serial` (and `stream`) interfaces gives each node
  an address, every node on the line is a peer, and a node sends only once the line is quiet.
  `rs485=rts` has the kernel drive the transmitter (Linux).
- `can` interfaces (Linux SocketCAN): Kin over a CAN bus, classic CAN or CAN FD, every node on
  the bus a peer (`iface bus can dev=can0 node=5 fd=on`). The framing (`kin_net::wire::can`)
  is `no_std`, for boards with a CAN controller.
- `kin tun` on Linux opens the TUN device with segmentation offload (`IFF_VNET_HDR`): the kernel
  hands over and takes 64 KB TCP packets, which Kin splits into and joins from MTU-sized
  datagrams, and packets move to and from sessions in batches. On a 1 Gbit/s link this cuts
  Kin's CPU time through the tunnel from about 5.3 to 3.35 CPU-seconds per GB, and the kernel's
  own TCP work inside the tunnel too. `--no-offload` turns it off; kernels that refuse it fall
  back to one packet per read and write.
- `Connection::send_datagrams` and `Connection::recv_datagrams_timeout`: batched datagram send
  and receive.
- `TunDevice::open_offload`, `TunDevice::offload` and `run_tun_bridge`.

### Changed
- **Breaking:** public enums and the config, options and stats structs of `kin-crypto`, `kin-net` and
  `kin-std` are `#[non_exhaustive]`, so later versions can add variants and fields in minor releases: a
  `match` on them needs a `_` arm, and a struct is built from its constructor or `Default` and then changed
  field by field. New constructors: `IfaceConfig::new`, `KissConfig::new`, `CanConfig::new`,
  `EthernetConfig::new`, `stream::Params::new`. CONTRIBUTING.md ("Types that may grow") lists which types
  stay exhaustive (#213).
- **Breaking:** `TransportParams` is `#[non_exhaustive]`, so later transport parameters can be added
  in minor versions. Build one with `TransportParams::new(link_id)` and set the fields you need (#202).
- **Breaking:** announce cap bit 7 now means "another capability byte follows" (up to 3 more, 7 cap bits
  each), so later versions can advertise new suites and features; `Announce::caps_more` and
  `Announce::has_cap`. No node sets it yet. A LAN beacon may be longer than 13 bytes; bytes after the
  network tag are ignored. `docs/spec/limits.md` lists the frozen format's limits and how each part is
  extended (#203).
- **Breaking:** the internal modules `kin_net::{announce, chain, dht, noise, path_seg, pqrec, relay,
  session}`, `kin_crypto::util` and `kin_std::sys` are public only with the new `unstable` feature, which
  is not covered by semver. `kin_crypto::field25519` is private. `kin-apps` and `kin-web` are documented
  as internal crates of `kin-cli`. CI checks the public API with `cargo-semver-checks` (#41, #64).
- **Breaking:** `kin tun` datagrams no longer carry the inner IPv6 header's addresses and payload
  length: both ends know them, and the receiver rebuilds the header (`docs/spec/transport.md` §5.1).
  That saves 34 bytes per packet, the largest tunnel MTU rises to 1377 (was 1343), and it is now
  the default (was 1280). Peers running an older `kin tun` can't exchange packets with this one
  (#175).
- **Breaking:** `kin tun` datagrams start with a 4-byte sequence number (`docs/spec/transport.md` §5.1),
  and the receiving side delivers packets to the TUN device in order, holding early ones for at most
  1.25 × the reordering it has seen plus 1 ms (at most 50 ms). Peers running an older `kin tun` can't
  exchange packets with this one. The largest tunnel MTU is 1343 (was 1347). TCP through the tunnel
  with 0–10 ms of per-packet jitter on a 4-core VM: 98–114 → 174–322 Mbit/s over 30 s, with no TCP
  retransmissions. Without jitter it costs ~5 % (8.8 → 8.4 Gbit/s on the same VM).
- `SiteClock` keeps one session to its time source between estimates, instead of opening a
  new one each time.
- `graph::Value::data` is a `graph::Data` instead of a `Vec<u8>`: owned bytes, or a view
  of shared memory on the local path. It dereferences to `[u8]` and compares with byte
  slices, arrays and vectors; `into_vec` gives a `Vec<u8>`.
- `kin_std::endpoint::Announce` has the announce's app data (`app_data`), and the daemon
  protocol is version 4 to carry it. Clients of version 3 or older still work, without it.
- The outgoing datagram queue finds the next datagram to send in constant time when none has
  a deadline, instead of scanning the whole queue for every packet. With many datagrams queued
  (`kin tun` with offload) this lowers the sender's CPU per GB by about 12 %.
- `kin tun` with offload reuses its buffers: one 64 KB read buffer, split packets stored back to
  back, and the buffers used to join segments, instead of allocating per read and per packet.
  About 9 % less CPU per GB through the tunnel.

### Fixed
- A boundary no longer looks a destination up again when the fragments of a new initiation reach it
  out of order: only a first fragment it already forwarded counts as a retransmission (#214).
- A session to an endpoint or daemon with several node threads now re-routes when its relay goes
  away: the re-route initiation goes to every node thread, since only the one holding the session can
  recognise it (`Node::reroute_init`). Before, it often reached another thread and the session closed
  with `PathLost` (#209).
- A packet that arrived late, below the largest in an ACK frame the peer had already
  acknowledged, was never acknowledged, so its sender counted it as lost and resent it. Under
  per-packet jitter that was about 1 % of a busy flow, all of it delivered. The receiver now
  keeps such packets until an ACK frame that reported them is acknowledged, and an ACK frame
  that can't hold every range still reports them. TCP through `kin tun` with 0–10 ms of
  jitter: 174–322 → 876–887 Mbit/s (#172).
- Under reordering, about 0.1 % of a fast session's packets failed to decode and were lost: right
  after the ACK of a packet that overtook older ones, few packets looked unacknowledged and the
  next one got a 1-byte packet number, though hundreds more were sent behind it within the
  jitter. A session now sizes packet numbers for the most packets it has ever had
  unacknowledged. TCP through `kin tun` with 0–10 ms of jitter: 70 → 97–118 Mbit/s (#170).
- `kin tun` reaches 1460 MB/s with no link limit (from 210) and uses 2.3 CPU-s/GB (from 3.3):
  the session's datagram receive queue (64 KiB, ~50 packets) and the endpoint's (1024
  datagrams) overflowed between reads, and each drop slowed the TCP inside the tunnel.
  `BoxFactory` now has a 256 KiB datagram send queue and a 1 MiB receive queue
  (`datagram_send_queue`, `datagram_recv_queue`, replacing `datagram_queue`); the endpoint
  keeps 4096 received datagrams (#168).
- BBR notices a path that got longer (a new route, a relay): a round's smallest RTT above 4×
  the RTT its window plans for, two rounds in a row, can't be its own queue, so it takes that
  RTT and looks for the bandwidth again in Startup. Before, the window stayed sized for the
  old RTT until min_rtt expired 10 s later, and ProbeBW took tens of seconds to recover
  (`kin tun` on a 40 ms, 100 Mbit/s link: 0.7 MB/s in the first 10 s, now 10.8) (#166).

## [0.2.0] - 2026-12-19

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
- Desktop and server platforms (release binaries with `.sha256` checksums):
  - Linux (`x86_64`, `aarch64`): tested on real hardware and natively in CI (static musl binaries).
  - Linux (`armv7`, `riscv64`, static musl): full test suite run under QEMU in CI.
  - macOS (`aarch64`, `x86_64`): `aarch64` tested natively in CI; `x86_64` cross-compiled and checked in CI.
  - Windows (`x86_64`, `.zip`): tested natively in CI; TUN via `wintun.dll` is built and not yet tested on a
    live adapter in CI.
  - FreeBSD (`x86_64`): tested in a FreeBSD 14.2 VM in CI.
- `kin-apps`, `kin-web`, `kin-cli`: file transfer, messages, ping, `kin trace`, device pairing with CPace, port
  forwarding, a SOCKS5 proxy, live video (`kin pipe`), HTTP and native web pages over `kin://`, `kin dump`.
- `kintv`: a desktop video player.
- Firmware (ready-to-flash release images with `.sha256` checksums):
  - RP2040, Heltec WiFi LoRa 32 V3 (with the `kinboot` A/B bootloader and signed updates), and Seeed XIAO
    ESP32-C6: tested on real hardware and built in CI.
  - RP2350 (Pico 2) and nRF52840 (RAK4631: USB, SX1262 LoRa and Bluetooth LE): built and clippy-checked in CI;
    not yet tested on real hardware.

### Documentation and verification

- Protocol specification in `docs/spec/`, with test vectors and a Python implementation that reproduces them.
- Tamarin models of the handshake, the hybrid suites, pairing and announce chains.
- Kani proofs for the 40 decoders of network input in `kin-net`.
- Lean 4 proofs of the replay window, packet number decoding and the hop retransmission window.
- Differential tests of `kin-crypto` against `libcrux` and other implementations.

[Unreleased]: https://github.com/vboucher07/kin/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/vboucher07/kin/compare/v0.2.0...v1.0.0
[0.2.0]: https://github.com/vboucher07/kin/releases/tag/v0.2.0
