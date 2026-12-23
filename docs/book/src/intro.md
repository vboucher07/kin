# Introduction

Kin is a network protocol and a Rust implementation of it. This book covers how to run it, how it works, and
how to configure it. The byte-level wire format is in the separate [specification](spec/overview.md).

## What Kin is

In Kin, a node's address is derived from its public keys. To connect to a node you need its address, and
the address is enough to authenticate it: no DNS lookup or certificate authority is involved. Every
session is end-to-end encrypted. Relays forward packets between nodes and never see session keys or plaintext.

The same protocol core (`kin-net`) is used on Linux PCs and on microcontrollers with 128 KiB of flash. Links
can be UDP, TCP, serial or RS-485, CAN, raw Ethernet, Bluetooth LE, LoRa or a KISS packet radio modem, and one
node can relay between any of them.

Kin provides:

- reliable streams, datagrams, and messages with deadlines inside each session;
- multi-hop relaying, with routes chosen by link speed and cost;
- sessions that survive an IP address change or a failed relay without a new handshake;
- a hybrid post-quantum handshake (X25519 + ML-KEM-768) on PCs;
- areas and a DHT, so announces do not flood an entire large network;
- applications built on top: file transfer, port forwarding, a SOCKS5 proxy, an IPv6 TUN device, web pages,
  live video, and global names.

## What Kin is not

Kin does not anonymize traffic. It hides the destination from an observer on the first link when it can, and
relays cannot read payloads, but an observer who sees several links can correlate traffic by timing and size.
Use Tor when you need anonymity.

Kin does not replace IP for the internet at large. It runs as an overlay on IP, or on its own over links like
serial and LoRa. Its scaling mechanisms beyond a few thousand areas have only been tested in a simulator.

The implementation has not been audited. See [Security model](security/model-and-proofs.md).

## Reading this book

- [Two PCs on a LAN](getting-started/two-pcs.md) installs Kin and sends a file between two machines.
- [A home network](getting-started/home-network.md) sets up a system daemon, an internet-facing relay, NAT
  traversal and port forwarding.
- [Microcontrollers and LoRa](getting-started/microcontrollers.md) covers the supported boards.
- The Concepts chapters explain identities, the handshake, routing, areas and names.
- The Reference chapters list every command, config directive and crate.
