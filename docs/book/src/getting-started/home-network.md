# A home network

This chapter sets up a permanent installation: a system daemon on each machine, a relay reachable from the
internet, and services exposed over Kin.

## The system daemon

The daemon owns the network interfaces and the identity, keeps the path table, relays for other nodes, and
serves local `kin` commands over a Unix socket. When a daemon is running, `kin` commands use it instead of
opening their own socket (`--no-daemon` turns this off).

Install it on Linux with systemd:

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin kin
sudo cp contrib/kin.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now kin
sudo usermod -aG kin "$USER"        # then log in again
```

The unit runs `kin daemon --system`, which:

- reads `/etc/kin/daemon.conf` if it exists, and otherwise listens on UDP port 4243 on every address;
- uses `/var/lib/kin/identity`, creating it on first start;
- listens on `/run/kin/daemon.sock`, mode `0660`, group `kin`.

The unit is sandboxed (`PrivateDevices`, inet and unix sockets only), which rules out serial and Bluetooth
interfaces. For those, add a drop-in that relaxes `PrivateDevices` and `RestrictAddressFamilies`.

A minimal `/etc/kin/daemon.conf`:

```text
relay on
iface lan udp bind=0.0.0.0:4243 broadcast=on discover=on
```

`kin status` shows the daemon's interfaces, paths and relayed sessions. The [configuration
reference](../reference/config.md) lists every directive.

## Links over the internet

An interface reachable from the internet should have a *network key*. Only nodes holding the same key can
announce, request paths or open sessions over that interface, or through it as a relay. On UDP, every
datagram carries a MAC under the key. Create one and copy it to each node that uses the link:

```sh
kin netkey new /etc/kin/wan.key
chmod 0600 /etc/kin/wan.key
```

A typical setup has one node with a public address (here a small VPS) and a home server behind NAT that
connects out to it:

```text
# On the VPS
iface wan-tcp tcp listen=0.0.0.0:4244 key-file=/etc/kin/wan.key rate=100M
iface wan-udp udp bind=0.0.0.0:4243 broadcast=off discover=off key-file=/etc/kin/wan.key rate=100M

# On the home server
iface lan    udp bind=0.0.0.0:4243 broadcast=on discover=on
iface edge   tcp connect=relay.example.org:4244 key-file=/etc/kin/wan.key rate=50M
iface edge-u udp bind=0.0.0.0:4245 broadcast=off discover=off peer=relay.example.org:4243 key-file=/etc/kin/wan.key rate=50M
```

The home server keeps both links open. On UDP it sends a keepalive every 25 seconds (`keepalive=`) so the NAT
keeps the mapping. A laptop elsewhere with the same key and a link to the VPS reaches the home server through
it.

When both endpoints have UDP links to the relay, they try to open a direct UDP path through their NATs, and the
session moves to it if that works. This fails behind symmetric NAT, in which case traffic stays on the relay.

`kin trace <address>` shows each hop to a destination with its link rate, cost, queue delay and RTT.

## Adding a device by pairing

Instead of copying the network key by hand, a new device can get it by pairing. Start its daemon with
`--pairable` while the key file named in its config does not exist yet:

```sh
kin daemon --config /etc/kin/daemon.conf --pairable
```

It prints an 8-digit code. On a node that already has the key, on the same LAN:

```sh
kin pair 4829-1053
```

The two nodes run CPace, a password-authenticated key exchange, over the code, then the existing node sends the
network key encrypted. A wrong code makes the exchange fail, and each attempt lets an attacker test only one guess of the code. The exchange is modeled in
Tamarin (`docs/model/pair_cpace.spthy`).

## Exposing services

The server commands below accept only peers listed in their allow file, unless given `--open`.

### Port forwarding

For time-limited access to a named service, use [offline grants](../reference/cli.md#offline-grants).
The following example uses the older allow-file mode.

On the machine with the service, list allowed client keys in `~/.config/kin/forward_allow`, then run:

```sh
kin serve-forward
```

On the client:

```sh
kin forward -L 127.0.0.1:8096:homeserver:127.0.0.1:8096
```

This forwards local port 8096 to port 8096 on `homeserver`'s side, like `ssh -L`. `-U` forwards UDP.

### SOCKS5 proxy

```sh
kin socks --listen 127.0.0.1:1080
```

Programs configured to use this SOCKS5 proxy (with remote name resolution, `socks5h`) can open
`<alias>.kin` and `<address>.kin`. Other host names are refused, so normal internet traffic does not go
through it by mistake.

### HTTP applications

```sh
kin serve-http --to 127.0.0.1:8080
```

This serves an existing local web application at `kin://<node>/`. `kin fetch kin://<node>/path` fetches from
it.

### Live video

```sh
# receiver
kin pipe recv --reconnect | mpv -

# sender
ffmpeg ... -f mpegts - | kin pipe send <receiver> --deadline 200 --keyframe-deadline 600 --min-rate 8M --reconnect
```

Frames that would arrive after their deadline are dropped instead of delaying the stream. `--min-rate` makes
the session fail at the handshake if no path is fast enough.
