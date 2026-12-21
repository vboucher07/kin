# netcmp

Benchmarks Kin against other transport stacks over emulated links. The numbers in the book's
[comparison chapter](../../docs/book/src/comparison.md) come from here. It measures one transfer's throughput, CPU
time per GB, connect time, round trips and bytes on the wire.

| Name | What runs |
|---|---|
| `kin` | `kin send` / `kin ping` / `kin listen` from this workspace (file transfer: reads a file from tmpfs and writes it to tmpfs), with the interface `rate=` set to the link's rate |
| `kin-mem` | hidden `kin bench send` / `kin bench listen` (transport only: writes a constant in-memory buffer and discards it on arrival, using the same `Endpoint`/`Stream` API and defaults as `kin send` — the same work `netcmp` does for TCP, TLS and QUIC) |
| `tcp` | `netcmp`: plain TCP (Linux, CUBIC) |
| `tls-aes`, `tls-chacha` | `netcmp`: TCP + TLS 1.3, rustls with ring, AES-128-GCM or ChaCha20-Poly1305 |
| `quic-aes`, `quic-chacha` | `netcmp`: QUIC, quinn 0.11 with its default congestion control (CUBIC), 64 MiB stream window |
| `quic-bbr` | as `quic-aes`, with quinn's BBR |
| `wg-tcp` | the Linux kernel WireGuard module, plain TCP inside |
| `wg-go` | wireguard-go in each namespace, same keys, addresses and MTU as kernel WireGuard |
| `nebula` | two Nebula hosts and a temporary CA, receiver as lighthouse |
| `yggdrasil` | two Yggdrasil nodes with a direct TCP peer link and IPv6 TUN interfaces |
| `kin-tun` | IPv6 over `kin tun`, using the profile's configured rate |
| `reticulum` | `rns` from PyPI (1.6.2 when measured), one `Resource` over a `Link`, UDPInterface |

`netcmp` is its own Cargo workspace, not a member of Kin's, so Kin's library crates do not depend on rustls or
quinn.

## Setup

Everything runs on one Linux host as root: two network namespaces joined by a veth pair, with `tc netem` on both
ends.

| Profile | netem on each end | Kin `rate=` |
|---|---|---|
| `local` | none | 40G |
| `lan` | 125 µs, 1 Gbit/s | 1G |
| `wan` | 20 ms, 100 Mbit/s | 100M |
| `wan1`, `wan5`, `wan10` | as `wan`, with 1 %, 5 % or 10 % loss each way | 100M |
| `jitter` | 0–10 ms per packet each way (`delay 5ms 5ms`, no rate limit), so packets arrive reordered | 1G |
| `radio` | 50 ms, 2 % loss, 1 Mbit/s, 200-packet queue | 1M |
| `mp`, `mp1` | two 100 Mbit/s links; Kin uses both (`mp`) or only the first (`mp1`) | 100M |

## Running

As root, from the repository root:

```sh
# once: WireGuard tools, and Reticulum in a venv
apt-get install --no-install-recommends wireguard-tools
python3 -m venv /root/rnsvenv && /root/rnsvenv/bin/pip install rns

cargo build --release -p kin-cli && (cd tools/netcmp && cargo build --release)
tools/netcmp/bench.sh setup target/release/kin tools/netcmp/target/release/netcmp

tools/netcmp/bench.sh profile wan5          # shape the link
tools/netcmp/bench.sh run kin 100000000     # one 100 MB file transfer; or kin-mem (transport only), tcp, quic-bbr, ...
tools/netcmp/bench.sh cpu 5                 # CPU s/GB at the current profile for both kin-mem and kin (or pass protos)
tools/netcmp/bench.sh rr early              # one cold request and reply with Kin, with early data
tools/netcmp/bench.sh threads kin-mem 1000000000  # CPU seconds and wake-ups per thread for one run

# two Kin builds (or a build and other protocols) in alternating runs, so background noise hits
# both; reports both transport-only (kin-mem) and file transfer (kin) by default
tools/netcmp/compare.sh wan5 10000000 6 /path/to/kin-old /path/to/kin-new quic-bbr
tools/netcmp/compare.sh cpu lan 3 /path/to/kin-old /path/to/kin-new
```

`bench.sh` works in `/root/cmp`. `KIN_BIN=<path>` runs another `kin` build than the one copied there by `setup`.
In `compare.sh`, set `KIN_PROTO=kin-mem` or `KIN_PROTO=kin` to run only one mode instead of both.

How the numbers are taken:

- CPU per GB (`bench.sh cpu`) reports two Kin numbers side by side:
  - **Transport only (`kin-mem`)**: sends a constant in-memory buffer and discards it on arrival, doing the
    same work as `netcmp`'s TCP, TLS and QUIC clients and leaving out file I/O. This is the number compared
    like-for-like with the other stacks in the comparison table.
  - **File transfer (`kin`)**: runs `kin send` to `kin listen`, which also reads the 1 GB file from tmpfs and
    writes it to tmpfs.
  Each measurement is user + system CPU of both endpoint processes, taking the difference between a 1 GB run
  and a 1-byte run of the same command (with input blobs pre-created and output files removed outside the timed
  window) so process start-up cancels out. WireGuard's `~10 s/GB` counts whole-host CPU because its crypto runs
  in kernel `wg-crypt` threads.
- Bytes on the wire are Ethernet frames counted on the veth in both directions, for a cold connect, one 64-byte
  request and its reply, and the close. The value is the minimum of 5 runs, since a background announce can
  land in a run.

## TCP through a tunnel

`bench.sh overlay PROTOCOL PROFILE [SECONDS] [RUNS]` starts a pair of nodes, connects them,
and measures one TCP stream through the tunnel with iperf3. The defaults are 10 seconds and
three runs. This command uses temporary namespaces and a private directory. The existing
`nsA` and `nsB` can stay up. Run `setup` first to provide the Kin binary and WireGuard keys.
Each overlay needs only its own tools in addition to Python 3, iproute2, ping and iperf3.

### Versions and settings

The recorded runs used six cores on Debian 13.7, kernel `7.0.2-6-pve`, iperf3 3.18
(`3.18-2+deb13u2`) and, for Kin TUN, the commit that last changed `overlay-results.jsonl`. Debian package versions are included
because the wireguard-go binary reports an older upstream version.

| Overlay | Package | Tunnel settings |
|---|---|---|
| Kin TUN | `cargo build --release -p kin-cli` | IPv6, MTU 1377, default offload settings, DNS disabled |
| Kernel WireGuard | `wireguard-tools=1.0.20210914-3` | IPv4, MTU 1420, ChaCha20-Poly1305 |
| wireguard-go | `wireguard-go=0.0.20231211-1+b9` (reports `v0.0.20230223`) | IPv4, MTU 1420, ChaCha20-Poly1305, GSO and GRO enabled |
| Nebula | `nebula=1.9.3+dfsg-6+b2` | IPv4, default MTU 1300, [`cipher: aes` (AES-256-GCM)](https://nebula.defined.net/docs/config/cipher/) |
| Yggdrasil | `yggdrasil=0.5.12-2+b4` | IPv6, default MTU 65535, [Ironwood encrypted sessions](https://github.com/Arceliar/ironwood#encrypted) (X25519 and XSalsa20-Poly1305) |

Both WireGuard implementations read the test keys generated by `setup`, use
`10.10.0.1/24` and `10.10.0.2/24`, and peer over UDP port 51820. Each wireguard-go
instance has a separate interface name because its control socket lives outside the
network namespace. An untimed trace confirmed successful `TUNSETOFFLOAD` and
`UDP_GRO` calls on both ends and batched sends with `UDP_SEGMENT` (SOL_UDP type 103).
The process CPU figures exclude iperf3 and work done by kernel workers. Kernel WireGuard
has no userspace tunnel process, so its CPU fields are absent.

Nebula uses a fresh CA to sign two host certificates for `10.11.0.0/24`. The sender has a
static mapping for the lighthouse on the receiving veth. Only the two isolated namespaces
share this network. Yggdrasil uses a direct `tcp://10.9.0.2:9001` link with multicast
discovery disabled and the default end-to-end encryption. Neither topology uses public peers.

### Reproduce the comparison

```sh
# In the repository root, as root, after setup
apt-get install --no-install-recommends iperf3 iputils-ping nebula yggdrasil wireguard-go
tools/netcmp/bench.sh overlay yggdrasil wan 10 3

# The run and cpu commands also accept the new userspace tunnels.
tools/netcmp/bench.sh profile lan
tools/netcmp/bench.sh run nebula 100000000
tools/netcmp/bench.sh cpu 3 wg-go

# Collect the full series, one line of JSON per run. Stop on the first failed run.
(
    set -e
    for profile in lan wan5 wan radio wan10 local wan1 jitter mp jumbo; do
        for proto in kin-tun wg-tcp wg-go nebula yggdrasil; do
            tools/netcmp/bench.sh overlay "$proto" "$profile" 10 3
        done
    done
) > tools/netcmp/overlay-results.jsonl
python3 tools/netcmp/overlay_report.py          # update the book and website
python3 tools/netcmp/overlay_report.py --check  # verify the checked-in tables
```

The tunnel starts on an unshaped link. Once a ping succeeds, the harness applies the
profile to both veth ends and times a new TCP connection with a monotonic clock. This
matches the warm tunnel convention in the original WireGuard comparison. In `mp` and
`mp1` all tunnels use only the first link, so the series measures that path once.

Throughput is iperf3's received byte count divided by receiver elapsed time and 10⁶.
CPU seconds per decimal GB come from sampling each daemon's Linux process CPU clock
(all threads) before and after the iperf3 client, including the control exchange.
Each total is calculated per run before taking medians. `cpu` uses the same 10-second
measurement for userspace tunnels. `run` uses the requested byte count. The original
`wg-tcp` commands still use the netcmp TCP client. Use `overlay wg-tcp` for the iperf3 baseline.

## Caveats

- Both ends and netem share the host's CPU, so `local` measures CPU speed more than the protocol.
- Each protocol uses its own congestion control: Kin BBR, TCP and quinn CUBIC unless stated, Reticulum its own
  windows. The host had no `tcp_bbr` module, so TCP with BBR was not measured.
- TLS uses a self-signed certificate, still checked. A real certificate chain adds 2 to 4 KB to the handshake.
- Reticulum runs in Python; its numbers measure that implementation, not a limit of the protocol.
