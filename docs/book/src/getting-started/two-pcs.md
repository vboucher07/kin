# Two PCs on a LAN

This chapter installs Kin on two Linux machines on the same network and sends messages and a file between them.

## Install

Kin needs Rust 1.89 or later. Install the `kin` command from crates.io and copy it where every user (and the
system daemon) can run it:

```sh
cargo install kin-cli --locked
sudo install -m 0755 ~/.cargo/bin/kin /usr/local/bin/kin
```

If only your user will run `kin`, the first command is enough. To build from a clone of the repository
instead:

```sh
cargo build --release -p kin-cli
sudo install -m 0755 target/release/kin /usr/local/bin/kin
```

## Create an identity

On both machines:

```sh
kin id new
kin id show
```

`kin id new` writes a random seed to `~/.config/kin/identity`. `kin id show` prints the public key and the
addresses of the built-in services. These addresses are computed from the key; nothing is registered anywhere.

## Listen on machine A

```sh
kin listen --dir ./inbox
```

This binds UDP port 4243, announces the `kin.files` destination, and prints a line like:

```text
listening on 0.0.0.0:4243 as kin.files 3f9c07a1d2e44b6f8a1c0e9b7d5f21aa (2 node threads)
```

The 32 hex characters are the address that machine B will use.

Kin finds peers on the LAN with UDP broadcast on port 4243 and a multicast beacon on UDP port 4244 (group
239.255.42.43, or ff12::4243 on IPv6). If a firewall blocks these, open both ports on the LAN interface, or on
machine B pass `--peer <machine A's IP>:4243` to each command.

## Connect from machine B

List the destinations this machine can hear:

```sh
kin peers
```

Give machine A's address a local name:

```sh
kin alias add server 3f9c07a1d2e44b6f8a1c0e9b7d5f21aa
```

Then:

```sh
kin ping server             # round-trip time, 5 pings
kin ping server early       # the first ping rides in the handshake (0-RTT)
kin msg server "hello"
kin send server ./archive.tar.zst
```

`kin send` uses one session for files under 64 MiB and up to three parallel sessions for larger ones
(`--sessions N` overrides this). Machine A writes the file to `./inbox/archive.tar.zst.part`, checks that the
whole length arrived, renames it, and confirms back to machine B.

## IPv6 over Kin

On Linux, `kin tun` creates a TUN device and gives the node an IPv6 address in `fd00::/8` derived from its
`kin.ip` destination. Run it on both machines:

```sh
sudo kin tun
```

In another terminal, `kin tun addr` prints the address. Ordinary programs can then reach the other machine
through Kin, even if the LAN itself only carries IPv4:

```sh
ping -6 fd3f:9c07:...
ssh user@fd3f:9c07:...
```

In the [comparison benchmark](../comparison.md#tcp-through-a-tunnel), one TCP stream through `kin tun` moved
about 1.5 GB/s with no link limit, against 1.1 GB/s for wireguard-go and 0.6 GB/s for kernel WireGuard on the
same machine. TCP inside the tunnel runs its own congestion control, so on lossy links it is slower than
`kin send`.

## Next

Each `kin` command above opened its own socket. For a machine that stays on, relays for others, or is shared by
several users, run the daemon: see [A home network](home-network.md).
