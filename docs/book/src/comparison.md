# Comparison with other protocols

This chapter compares Kin with TCP + TLS 1.3, QUIC, WireGuard, Reticulum, Tor and LoRaWAN: first by
measurement, then by design.

## Measurements

All numbers come from [`tools/netcmp`](../../../tools/netcmp/README.md) in one Linux container with 6 cores:
two network namespaces joined by a `veth` pair, shaped with `tc netem` on both ends. Both ends and netem share
the same cores.
Each value is the median of 3 runs of a 1 GB transfer (20 MB for Reticulum).

| Scenario | Kin (AES-256-GCM, BBR) | TCP (CUBIC) | TCP + TLS 1.3 (AES) | QUIC (quinn, AES, BBR) | WireGuard + TCP | Reticulum (`rns` 1.6.2) |
|---|---:|---:|---:|---:|---:|---:|
| No link limit | 2 222 MB/s (ChaCha20: 690) | 10 673 MB/s | 4 626 MB/s | 1 013 MB/s (CUBIC: 1 209) | 696 MB/s | 9.5 MB/s |
| 1 Gbit/s, 0.25 ms RTT | 118.5 MB/s | 119.5 MB/s | 119.3 MB/s | 116.1 MB/s | 114.4 MB/s | 9.1 MB/s |
| CPU time at 1 Gbit/s, both ends | 1.65 s/GB ¹ (file: 2.01) | 0.17 s/GB | 0.45 s/GB | 2.09 s/GB | ~10 s/GB | 199 s/GB |
| 100 Mbit/s, 40 ms, 1 % loss | 10.60 MB/s | 0.55 MB/s | 0.59 MB/s | 10.65 MB/s | 0.37 MB/s | 0.09 MB/s |
| 100 Mbit/s, 40 ms, 5 % loss | 8.33 MB/s | 0.18 MB/s | 0.18 MB/s | 8.46 MB/s | 0.13 MB/s | 0.01 MB/s |
| 100 Mbit/s, 40 ms, 10 % loss | 6.33 MB/s | 0.08 MB/s | not run | 5.47 MB/s | not run | not run |
| 1 Gbit/s, 0–20 ms jitter | 102 MB/s | 4 MB/s | not run | 2.2 MB/s | not run | not run |
| 1 Mbit/s, 100 ms, 2 % loss | 110.6 kB/s | 114.9 kB/s | 95.6 kB/s | 114.5 kB/s | 79.4 kB/s | 19.0 kB/s |
| Connect, 40 ms RTT | 41 ms | 40 ms | 81 ms | 42 ms | 40 ms ² | 80 ms |
| Request and reply from cold, 40 ms RTT | 41 ms ³ | ~80 ms | ~121 ms | ~82 ms | ~80 ms ² | ~160 ms |
| Bytes on the wire, cold 64-byte exchange | 1 389 B, 13 packets | 1 073 B, 14 | 2 662 B, 18 | 10 950 B, 20 | 2 301 B, 16 | 1 598 B, 10 |
| Two 100 Mbit/s links, one transfer | 23.2 MB/s | 11.6 MB/s | 11.6 MB/s | 11.7 MB/s | 11.4 MB/s | not run |

¹ Transport only (`kin-mem`: `kin bench send` to `kin bench listen` using the same `Endpoint`/`Stream` API
and defaults as `kin send`): sends a constant in-memory buffer and discards it on arrival, matching the work
`netcmp` does for TCP, TLS and QUIC and leaving out file I/O (0.82 s sender, 0.82 s receiver). Full file
transfer (`kin send` to `kin listen`, which also reads the 1 GB file from tmpfs and writes it to tmpfs) is
**2.01 s/GB** (0.99 s sender, 1.02 s receiver). Measured as user + system CPU of both endpoint processes,
1 GB run minus 1-byte run, median of 5 runs (`tools/netcmp/bench.sh cpu 5`); WireGuard's `~10 s/GB` counts
whole-host CPU including kernel `wg-crypt` threads.
² WireGuard's tunnel was already up; a cold WireGuard handshake adds one round trip.
³ With early data (`connect_early`). Without it, about 81 ms. The other protocols' values in this row are their
measured connect time plus one round trip.

TLS used a self-signed certificate; a real certificate chain adds 2 to 4 KB to the TLS exchange.

### Reading the table

- On a clean link all protocols fill it. Without a link limit, Kin is behind kernel TCP and TLS, which hand
  the kernel 64 KB writes and use segmentation offload in the NIC driver. Kin, like QUIC, processes about
  1 400-byte UDP packets in user space. With 2 or 3 sessions (`kin send --sessions`), Kin reaches about
  3.7 GB/s on an 8-core desktop.
- With random loss, protocols using CUBIC (Linux TCP and quinn's default) slow down sharply, because CUBIC
  treats every loss as congestion. Kin and QUIC with BBR do not. Linux TCP configured with BBR closes most of
  this gap.
- Under jitter, packets arrive out of order. Kin's loss detection tolerates this; TCP's and quinn's do not.
- Only Kin uses both links in the two-link case. Multipath TCP and multipath QUIC exist but were not tested.
- Reticulum's numbers measure its Python implementation, not a limit of its protocol.
- `kin tun` (IPv6 over Kin) is slower than `kin send`: `curl` over it reached 354 to 518 MB/s, because each
  packet takes a system call and TCP runs its own congestion control inside the tunnel.

### Reproducing

On Linux, as root (for namespaces, `veth` and `tc netem`):

```sh
cargo build --release -p kin-cli
(cd tools/netcmp && cargo build --release)

# optional: WireGuard and Reticulum
sudo apt-get install --no-install-recommends wireguard-tools
python3 -m venv /tmp/rnsvenv && /tmp/rnsvenv/bin/pip install rns

sudo tools/netcmp/bench.sh setup target/release/kin tools/netcmp/target/release/netcmp
sudo tools/netcmp/bench.sh profile wan5        # local, lan, wan, wan1, wan5, wan10, jitter, radio, mp, mp1
sudo tools/netcmp/bench.sh run kin 100000000   # file transfer; or kin-mem (transport only), tcp, quic-bbr, ...

# CPU time per GB at 1 Gbit/s (reports both transport-only and file transfer)
sudo tools/netcmp/bench.sh profile lan
sudo tools/netcmp/bench.sh cpu 5

# two Kin builds in alternating runs, optionally with other protocols
sudo tools/netcmp/compare.sh wan5 10000000 6 /path/to/kin-a /path/to/kin-b quic-bbr tls-aes
```

`tools/netcmp` is its own Cargo workspace, so the benchmark's dependencies (rustls, quinn) do not enter Kin's.

## Design differences

**TCP + TLS 1.3 and QUIC** address a server by IP address and authenticate it with a certificate from a CA,
found through DNS. Kin addresses the key directly and needs neither. QUIC connections survive a client address
change; Kin sessions also survive the failure of a relay in the middle, which does not exist in QUIC's model.
TLS and QUIC have years of deployment, several independent implementations, formal analyses and audits. Kin has
one implementation and no audit.

**WireGuard** is a point-to-point tunnel between peers configured by hand. It uses the same Noise IK pattern as
Kin. It has no relaying, routing or discovery; Kin has all three. WireGuard runs in the kernel and has been
audited and formally analyzed.

**Reticulum** has the same goals as Kin (addresses from keys, any medium, no infrastructure), and Kin started from
its ideas. The protocols are not compatible. The differences: Kin uses a Noise IK handshake with forward secrecy
from the first packet and hybrid post-quantum key exchange, label-switched relays, congestion control and
multipath, and runs on microcontrollers with the same code as on PCs.

**Tor** provides anonymity: three-hop onion routing and fixed-size cells hide who talks to whom, at the cost of
latency and throughput. Kin does not try to provide this. Its relays cannot read traffic, and it can hide the
destination from the first link, but an observer of several links can match traffic by timing.

**LoRaWAN** sends a sensor reading with 13 bytes of overhead, using a 4-byte MIC, and relies on a network server
that holds the session keys. Kin uses 21 bytes, with a 16-byte authentication tag, and the keys stay with the two
endpoints. LoRaWAN is single-hop from device to gateway; Kin can relay over several radio hops.

## Where Kin is behind

- **Trust.** No audit, one implementation, little use outside this project.
- **CPU per byte.** Behind kernel TCP and TLS, which benefit from kernel and NIC offloads.
- **Ecosystem.** No operating system ships Kin; existing applications need `kin tun`, `kin forward` or
  `kin socks`.
- **Scale.** Areas and the DHT have run on real machines; location numbers and signed paths only in the
  simulator.
