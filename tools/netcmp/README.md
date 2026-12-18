# netcmp

Benchmarks Kin against other transport stacks over emulated links. The numbers in the book's
[comparison chapter](../../docs/book/src/comparison.md) come from here. It measures one transfer's throughput, CPU
time per GB, connect time, round trips and bytes on the wire.

| Name | What runs |
|---|---|
| `kin` | `kin send` / `kin ping` / `kin listen` from this workspace, with the interface `rate=` set to the link's rate |
| `tcp` | `netcmp`: plain TCP (Linux, CUBIC) |
| `tls-aes`, `tls-chacha` | `netcmp`: TCP + TLS 1.3, rustls with ring, AES-128-GCM or ChaCha20-Poly1305 |
| `quic-aes`, `quic-chacha` | `netcmp`: QUIC, quinn 0.11 with its default congestion control (CUBIC), 64 MiB stream window |
| `quic-bbr` | as `quic-aes`, with quinn's BBR |
| `wg-tcp` | the Linux kernel WireGuard module, plain TCP inside |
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
tools/netcmp/bench.sh run kin 100000000     # one 100 MB transfer; or tcp, quic-bbr, ...
tools/netcmp/bench.sh rr early              # one cold request and reply with Kin, with early data
tools/netcmp/bench.sh threads kin 1000000000   # CPU seconds and wake-ups per thread for one run

# two Kin builds (or a build and other protocols) in alternating runs, so background noise hits
# both; prints each one's runs and the median
tools/netcmp/compare.sh wan5 10000000 6 /path/to/kin-old /path/to/kin-new quic-bbr
```

`bench.sh` works in `/root/cmp`. `KIN_BIN=<path>` runs another `kin` build than the one copied there by `setup`.

How the numbers are taken:

- CPU per GB counts both ends and the kernel (WireGuard's crypto runs in kernel threads). It is the difference
  between a 1 GB run and a 1-byte run of the same command, so process start-up cancels out.
- Bytes on the wire are Ethernet frames counted on the veth in both directions, for a cold connect, one 64-byte
  request and its reply, and the close. The value is the minimum of 5 runs, since a background announce can
  land in a run.

## Caveats

- Both ends and netem share the host's CPU, so `local` measures CPU speed more than the protocol.
- Each protocol uses its own congestion control: Kin BBR, TCP and quinn CUBIC unless stated, Reticulum its own
  windows. The host had no `tcp_bbr` module, so TCP with BBR was not measured.
- TLS uses a self-signed certificate, still checked. A real certificate chain adds 2 to 4 KB to the handshake.
- Reticulum runs in Python; its numbers measure that implementation, not a limit of the protocol.
