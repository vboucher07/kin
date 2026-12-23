# Comparison with other protocols

This chapter compares Kin with TCP + TLS 1.3, QUIC, WireGuard, Yggdrasil, Nebula, Reticulum, Tor and LoRaWAN: first by
measurement, then by design.

## Measurements

All numbers come from [`tools/netcmp`](../../../tools/netcmp/README.md) in one Linux container with 6 cores:
two network namespaces joined by a `veth` pair, shaped with `tc netem` on both ends. Both ends and netem share
the same cores.
In the first table, each value is the median of 3 runs of a 1 GB transfer (20 MB for Reticulum; smaller files
on the lossy and slow profiles). Kin's column was measured again on 1.0.0; the other columns come from earlier
runs in the same container.

| Scenario | Kin (AES-256-GCM, BBR) | TCP (CUBIC) | TCP + TLS 1.3 (AES) | QUIC (quinn, AES, BBR) | WireGuard + TCP | Reticulum (`rns` 1.6.2) |
|---|---:|---:|---:|---:|---:|---:|
| No link limit | 2 326 MB/s | 10 673 MB/s | 4 626 MB/s | 1 013 MB/s (CUBIC: 1 209) | 696 MB/s | 9.5 MB/s |
| 1 Gbit/s, 0.25 ms RTT | 117.2 MB/s | 119.5 MB/s | 119.3 MB/s | 116.1 MB/s | 114.4 MB/s | 9.1 MB/s |
| CPU time at 1 Gbit/s, both ends | 1.28 s/GB ¹ (file: 1.63) | 0.17 s/GB | 0.45 s/GB | 2.09 s/GB | ~10 s/GB | 199 s/GB |
| 100 Mbit/s, 40 ms, 1 % loss | 10.71 MB/s | 0.55 MB/s | 0.59 MB/s | 10.65 MB/s | 0.37 MB/s | 0.09 MB/s |
| 100 Mbit/s, 40 ms, 5 % loss | 8.70 MB/s | 0.18 MB/s | 0.18 MB/s | 8.46 MB/s | 0.13 MB/s | 0.01 MB/s |
| 100 Mbit/s, 40 ms, 10 % loss | 6.41 MB/s | 0.08 MB/s | not run | 5.47 MB/s | not run | not run |
| 1 Gbit/s, 0–20 ms jitter | 95.2 MB/s | 4 MB/s | not run | 2.2 MB/s | not run | not run |
| 1 Mbit/s, 100 ms, 2 % loss | 112.9 kB/s | 114.9 kB/s | 95.6 kB/s | 114.5 kB/s | 79.4 kB/s | 19.0 kB/s |
| Connect, 40 ms RTT | 82 ms ³ | 40 ms | 81 ms | 42 ms | 40 ms ² | 80 ms |
| Request and reply from cold, 40 ms RTT | 122 ms ³ | ~80 ms | ~121 ms | ~82 ms | ~80 ms ² | ~160 ms |
| Bytes on the wire, cold 64-byte exchange | 6 829 B, 20 packets ³ | 1 073 B, 14 | 2 662 B, 18 | 10 950 B, 20 | 2 301 B, 16 | 1 598 B, 10 |
| Two 100 Mbit/s links, one transfer | 23.4 MB/s | 11.6 MB/s | 11.6 MB/s | 11.7 MB/s | 11.4 MB/s | not run |

¹ Transport only (`kin-mem`: `kin bench send` to `kin bench listen` using the same `Endpoint`/`Stream` API
and defaults as `kin send`): sends a constant in-memory buffer and discards it on arrival, matching the work
`netcmp` does for TCP, TLS and QUIC and leaving out file I/O (0.70 s sender, 0.58 s receiver). Full file
transfer (`kin send` to `kin listen`, which also reads the 1 GB file from tmpfs and writes it to tmpfs) is
**1.63 s/GB** (0.86 s sender, 0.77 s receiver). Measured as user + system CPU of both endpoint processes,
1 GB run minus 1-byte run, median of 5 runs (`tools/netcmp/bench.sh cpu 5`); WireGuard's `~10 s/GB` counts
whole-host CPU including kernel `wg-crypt` threads.
² WireGuard's tunnel was already up; a cold WireGuard handshake adds one round trip.
³ First contact between two PCs, with the default settings: the initiator first fetches the destination's
ML-KEM-768 key (1 184 bytes, one round trip), then runs the hybrid handshake with `pq-auth`, so a connect takes two
round trips and a request and its reply three. Early data (`connect_early`) and `pq-auth off` gave the same
times in these runs. The key is fetched once: a daemon that keeps it skips that round trip on later
connections. The other protocols' request-and-reply values are their measured connect time plus one round trip.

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
- `kin tun` (IPv6 over Kin) carries any TCP or UDP traffic; [TCP through a tunnel](#tcp-through-a-tunnel)
  compares it with WireGuard, Nebula and Yggdrasil.

### TCP through a tunnel

These measurements put the same application on each tunnel. One TCP stream runs from
`iperf3` client to server. Each cell is the median of three 10-second runs. Throughput uses
bytes received and elapsed receiver time. Connect time measures a fresh TCP connection after
the peers have established their tunnel. It excludes daemon startup, discovery and the first
tunnel handshake. The first-path profile uses one of the two links in the multipath benchmark.

CPU time counts user and system time for each tunnel process, excluding `iperf3`. Each total
is the median of the per-run sums, so it can differ from the sum of the two medians. There
is no equivalent process for kernel WireGuard. The earlier table's estimate uses whole-host CPU.
On the slowest profiles, even a few milliseconds of background work can change the per-GB
figure considerably.

<!-- overlays begin -->
#### TCP throughput in MB/s

| Profile | Kin TUN | Kernel WireGuard | wireguard-go | Nebula | Yggdrasil |
|---|---:|---:|---:|---:|---:|
| 1 Gbit/s, 0.25 ms RTT | 115 | 114 | 114 | 114 | 119 |
| No link limit | 1478 | 633 | 1117 | 374 | 744 |
| No limit, 9,000-byte veth MTU | 1489 | 647 | 1120 | 368 | 745 |
| 100 Mbit/s, 40 ms RTT | 10.8 | 11.2 | 11.2 | 11.1 | 11.7 |
| 100 Mbit/s, 40 ms RTT, 1% loss | 0.627 | 0.431 | 1.32 | 0.522 | 1.64 |
| 100 Mbit/s, 40 ms RTT, 5% loss | 0.209 | 0.131 | 0.183 | 0.117 | 0.295 |
| 100 Mbit/s, 40 ms RTT, 10% loss | 0.0914 | 0.0633 | 0.102 | 0.0653 | 0.102 |
| 0–10 ms jitter each way | 34.1 | 1.58 | 20.4 | 5.02 | 0.832 |
| 1 Mbit/s, 100 ms RTT, 2% loss | 0.0905 | 0.0778 | 0.103 | 0.0908 | 0.103 |
| First path, 100 Mbit/s, 10 ms RTT | 11.0 | 11.4 | 11.4 | 11.3 | 11.8 |

#### TCP connect time in ms

| Profile | Kin TUN | Kernel WireGuard | wireguard-go | Nebula | Yggdrasil |
|---|---:|---:|---:|---:|---:|
| 1 Gbit/s, 0.25 ms RTT | 0.515 | 0.503 | 0.482 | 0.447 | 0.550 |
| No link limit | 0.281 | 0.210 | 0.236 | 0.211 | 0.295 |
| No limit, 9,000-byte veth MTU | 0.258 | 0.174 | 0.211 | 0.201 | 0.314 |
| 100 Mbit/s, 40 ms RTT | 40.4 | 40.3 | 40.4 | 40.3 | 40.4 |
| 100 Mbit/s, 40 ms RTT, 1% loss | 40.3 | 40.6 | 40.3 | 40.3 | 40.5 |
| 100 Mbit/s, 40 ms RTT, 5% loss | 40.3 | 40.4 | 40.4 | 40.2 | 120 |
| 100 Mbit/s, 40 ms RTT, 10% loss | 40.4 | 40.3 | 40.4 | 40.2 | 40.5 |
| 0–10 ms jitter each way | 11.5 | 12.8 | 14.2 | 9.44 | 10.7 |
| 1 Mbit/s, 100 ms RTT, 2% loss | 102 | 103 | 103 | 102 | 461 |
| First path, 100 Mbit/s, 10 ms RTT | 10.3 | 10.3 | 10.3 | 10.4 | 10.4 |

#### CPU seconds per GB at the sender / receiver / both ends

| Profile | Kin TUN | wireguard-go | Nebula | Yggdrasil |
|---|---:|---:|---:|---:|
| 1 Gbit/s, 0.25 ms RTT | 1.40 / 1.34 / 2.74 | 2.03 / 2.29 / 4.32 | 4.18 / 5.01 / 9.19 | 2.27 / 2.21 / 4.49 |
| No link limit | 1.29 / 1.17 / 2.46 | 1.88 / 2.09 / 3.97 | 4.40 / 4.25 / 8.66 | 2.23 / 2.22 / 4.45 |
| No limit, 9,000-byte veth MTU | 1.29 / 1.16 / 2.46 | 1.88 / 2.10 / 3.97 | 4.46 / 4.29 / 8.75 | 2.23 / 2.22 / 4.45 |
| 100 Mbit/s, 40 ms RTT | 8.45 / 9.48 / 17.9 | 3.86 / 4.19 / 8.05 | 5.08 / 6.71 / 11.8 | 2.60 / 2.65 / 5.25 |
| 100 Mbit/s, 40 ms RTT, 1% loss | 11.1 / 11.4 / 22.6 | 11.7 / 11.5 / 23.2 | 12.9 / 14.4 / 27.3 | 4.46 / 4.87 / 9.33 |
| 100 Mbit/s, 40 ms RTT, 5% loss | 22.7 / 20.8 / 43.5 | 25.9 / 27.1 / 53.1 | 28.1 / 32.0 / 60.0 | 7.92 / 10.2 / 18.0 |
| 100 Mbit/s, 40 ms RTT, 10% loss | 37.2 / 34.5 / 71.6 | 37.5 / 40.5 / 78.1 | 47.2 / 46.2 / 95.4 | 12.0 / 18.2 / 30.2 |
| 0–10 ms jitter each way | 2.91 / 2.56 / 5.47 | 2.25 / 2.46 / 4.73 | 7.38 / 8.55 / 15.9 | 4.95 / 7.45 / 12.4 |
| 1 Mbit/s, 100 ms RTT, 2% loss | 53.0 / 59.0 / 112 | 41.0 / 45.0 / 86.0 | 39.8 / 44.3 / 84.1 | 14.4 / 16.5 / 31.0 |
| First path, 100 Mbit/s, 10 ms RTT | 7.36 / 8.99 / 16.4 | 3.92 / 4.25 / 8.17 | 5.03 / 6.74 / 11.8 | 2.64 / 2.67 / 5.32 |

<!-- overlays end -->

What the tunnel tables show:

- With no link limit, Kin TUN moves 1478 MB/s, against 1117 for wireguard-go, 744 for Yggdrasil and 633
  for kernel WireGuard, and uses less CPU per GB than wireguard-go (2.5 vs 4.0 s/GB).
- On the rate-limited LAN profile, Kin TUN reaches 114.6 MB/s against wireguard-go's 114.4. Kin's
  compressed tunnel header raises its default MTU to 1377 (from 1280); WireGuard uses 1420. On the
  longer 40 ms WAN profile, Kin reaches 10.8 MB/s against 11.2 for wireguard-go.
- With jitter, packets arrive out of order and the TCP inside the tunnel slows down. Kin TUN does best
  there (34.1 MB/s), then wireguard-go (20.4): Kin puts packets back in order before the TUN device, so
  the TCP inside sees few of them out of order. The others pass them on as they arrive.
- On lossy links, throughput is set by the TCP inside the tunnel and is low for all of them. Yggdrasil
  does best because it carries the tunnel over TCP, which recovers losses on the link before the inner TCP
  sees them.
- The CPU time per GB on the slow profiles is high for every tunnel because little data is moved; it is
  mostly the cost of keeping the tunnel running.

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

# Optional overlays require the binaries listed in tools/netcmp/README.md.
for proto in kin-tun wg-tcp wg-go nebula yggdrasil; do
    sudo tools/netcmp/bench.sh overlay "$proto" lan 10 3
done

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
Kin. It has no relaying, routing or discovery; Kin has all three. The Linux kernel and wireguard-go provide two implementations.
The WireGuard protocol has been audited and formally analyzed.

**Yggdrasil** carries IPv6 over a mesh with addresses derived from public keys.
Here the peers have one direct TCP link, so the application runs TCP inside TCP.

**Nebula** uses a certificate authority to assign overlay addresses. The receiver acts as
the lighthouse and the two hosts exchange packets directly over UDP.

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
