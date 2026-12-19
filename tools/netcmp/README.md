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

## Caveats

- Both ends and netem share the host's CPU, so `local` measures CPU speed more than the protocol.
- Each protocol uses its own congestion control: Kin BBR, TCP and quinn CUBIC unless stated, Reticulum its own
  windows. The host had no `tcp_bbr` module, so TCP with BBR was not measured.
- TLS uses a self-signed certificate, still checked. A real certificate chain adds 2 to 4 KB to the handshake.
- Reticulum runs in Python; its numbers measure that implementation, not a limit of the protocol.
