# Configuration file

A node's interfaces, identity, relaying, areas, DHT and post-quantum settings are set in a text file, given with
`--config PATH`. `kin daemon --system` reads `/etc/kin/daemon.conf`.

Lines starting with `#` and blank lines are ignored. Interface names must be unique, 1–15 characters from
`a-z`, `0-9`, `-`, `_` (up to 255 interfaces per node).

The directives under "Area & DHT directives", and others that exist only for a part the specification lists
as experimental ([§3](../../../spec/README.md#3-stability)), can change in a 1.x minor version. The rest are
covered by semver from 1.0.0.

## Example

```text
# Identity & global node settings
identity /var/lib/kin/identity
relay on
trace on

# Local LAN (UDP broadcast + multicast discovery)
iface lan udp bind=0.0.0.0:4243 broadcast=on discover=on

# Internet-facing links protected by a shared network key
iface wan-tcp tcp listen=0.0.0.0:4244 key-file=/etc/kin/wan.key rate=100M
iface home    tcp connect=relay.example.org:4244 key-file=/etc/kin/wan.key rate=50M cost=8

# USB serial link to a microcontroller board
iface lora1 serial device=/dev/serial/by-id/usb-Kin_... baud=921600 mtu=512 arq=on

# Kin over SSH: the far host runs a stream interface with listen=/run/kin/link.sock
iface far stream rate=20M -- ssh -T far.example.org kin link /run/kin/link.sock

# Packet radio through Direwolf's KISS port; station 12 on a shared channel
iface vhf kiss connect=127.0.0.1:8001 node=12 rate=1200

# Raw Ethernet frames, no IP needed (Linux, CAP_NET_RAW)
iface lan ethernet dev=eth0

# RS-485 line through a USB adapter; node 3 of several
iface rs serial device=/dev/serial/by-id/usb-FTDI_USB_RS485-if00 baud=115200 node=3

# CAN FD bus (Linux SocketCAN); every node on it needs its own node= address
iface bus can dev=can0 node=5 fd=on rate=2M

# Bluetooth LE L2CAP link (Linux)
iface bt1 ble addr=02:00:00:00:00:01

# Optional: area boundary + DHT + global destinations
area-cert /etc/kin/home.cert
area-pq   /etc/kin/home.pqcert
area-hint 203.0.113.10:4243
direct-links 8
global kin.web
global kin.files
```

## Global directives

| Directive | Default | Description |
|---|---|---|
| `identity PATH` | `~/.config/kin/identity` (or `/var/lib/kin/identity` for `--system`) | Path to the 32-byte identity seed file. Overridden by `--identity` or `$KIN_IDENTITY` (except for `--system`). |
| `relay on\|off` | `on` | Whether this node forwards traffic for other nodes. |
| `trace on\|off` | `on` | Whether this node answers `kin trace` probes (as a relay and as a session endpoint). |
| `address-v2 on\|off` | `on` | Derive version-2 addresses committing to both classical and post-quantum public keys. Changing this changes every destination address of the node. |
| `announce-chain on\|off` | Same as `address-v2` | Attach 32-byte hash-chain sequence tokens to version-2 announces (8 s slots) so a quantum Ed25519 forger cannot advance announce sequences. |
| `pq-auth on\|off` | `on` | Authenticate as initiator with ML-KEM where accepted (suites 5/7), exposing your post-quantum ID (`pk:pq_id` in allow files). Initiations are ~2.5 KB and carry no 0-RTT early data. |

## Area & DHT directives

| Directive | Default | Description |
|---|---|---|
| `area-cert PATH` | none | Marks this node as a boundary of the certificate's area (created with `kin area cert`). Requires at least one area interface and one `area=backbone` interface. |
| `area-pq PATH` | none | Hybrid Ed25519 + ML-DSA post-quantum area certificate (`kin area pq`). Published in the DHT; requires `pq-dest` records for global destinations in this area. |
| `area-hint ADDR:PORT` | none | Public UDP address advertised in area announces so other boundaries can open direct backbone links. |
| `direct-links N` | `0` | Maximum number of direct backbone UDP links to open automatically to other boundaries advertising hints. |
| `dht on\|off` | `off` (always `on` on boundaries) | Run a Kademlia DHT node on the backbone even without `area-cert` (e.g. a single-node area). |
| `dht-key PATH` | none | Run a closed DHT: every DHT envelope carries a MAC under this 32-byte key (`kin netkey new`). |
| `global APP` | none | Mark application `APP` as global so the area boundary publishes it in the DHT (repeatable; `global *` publishes all destinations). |
| `pq-records off\|on\|require` | `on` | Policy for checking `pq-dest` records when resolving DHT locators: `on` checks when present (and enforces when the area requires it), `require` refuses any destination without one. |
| `emergency TOWN` | none | Advertise to the local area which town zone's `emergency` service answers calls for help (`kin emergency`). |
| `names on\|off` | `off` | Resolve global names for the local area (`kin.names`): walk and cache grants and records for clients, which check everything themselves. Usually on boundaries; needs a root list installed. |

## Interface directives

Syntax:

```text
iface <NAME> <udp|tcp|serial|stream|can|ethernet|kiss|ble> [key=value ...]
iface <NAME> stream [key=value ...] -- COMMAND [ARGS ...]
```

### Common interface keys

| Key | Default | Description |
|---|---|---|
| `rate=RATE` | Auto-detected NIC speed (`10G` on loopback; `baud × 0.8` on serial; `10M` on stream; `250k` on CAN) | Usable link rate in bit/s. Accepts `k`, `M`, `G` suffixes (powers of 1000). On half-duplex radios, set this to real usable throughput. |
| `cost=N` | Derived from `rate` | Routing cost added by relays forwarding over this interface. Lower cost wins. |
| `relay=on\|off` | `on` | Allow relaying over this specific interface. |
| `relay-share=0..100` | `100` at ≥ 10 Mbit/s, `10` below (`0` for `own-first`) | Percentage of `rate` allocated to relayed traffic. |
| `relay-policy=cap\|share\|own-first` | `cap` | `cap`: never exceed `relay-share`; `share`: guarantee `relay-share` plus any unused local bandwidth; `own-first`: prioritize local traffic, relay with whatever remains. |
| `mtu=BYTES` | Medium default (1,400 B on UDP) | Maximum packet size carried by this link (e.g. `255` for LoRa, `512` for MCU USB/serial, `8900` for 9,000-byte jumbo Ethernet). |
| `key-file=PATH` | none | 32-byte network key (`kin netkey new`) authenticating peers on UDP (per-datagram MAC) or TCP. |
| `area=NAME\|backbone` | Implicit area `0` (flat) | Local flooding domain label (up to 254 names per node), or `backbone` for inter-area links. |
| `arq=on\|off` | `off` | Per-hop ARQ recovery: numbers, ACKs, and resends lost frames locally on lossy radio or serial hops. |

### Kind-specific keys

**`udp`:**
- `bind=ADDR:PORT` *(required)* — local UDP socket address (`:0` picks an ephemeral port).
- `broadcast=on|off|IPv4` *(default `on`)* — `on` broadcasts to `255.255.255.255`; an IPv4 address sends to that
  subnet broadcast address.
- `peer=ADDR:PORT` or `peer=HOST:PORT` *(repeatable)* — unicast peer; hostnames re-resolve at startup, every
  5 minutes, and during path repair.
- `keepalive=SECONDS|off` *(default `25`)* — periodic echo to keep NAT mappings open and learn our public
  UDP address.
- `discover=on|off` *(default `on`)* — LAN multicast peer discovery on UDP port `4244`.

**`tcp`:**
- `listen=ADDR:PORT` — accept incoming TCP peers (packets framed with a 2-byte little-endian length).
- `connect=HOST:PORT` *(repeatable)* — maintain an outbound TCP connection, re-resolving and reconnecting
  automatically on failure.

**`serial`:**
- `device=PATH` *(required)* — serial port path (prefer `/dev/serial/by-id/...` or `/dev/serial/by-path/...`).
- `baud=N` *(default `115200`)* — baud rate (ignored on USB CDC ports, where it only sets default pacing unless
  `rate=` is set; use `baud=4000000` on USB CDC boards to avoid capping throughput).
- `node=1..254` — this node's address on a multi-drop line such as RS-485, where every node on the line is a
  peer. Without it the link is point to point. Every node on the line needs `node=` and its own address.
- `rs485=auto|rts` *(default `auto`, with `node=`)* — who switches the RS-485 transmitter on: `auto` for
  adapters that do it themselves (most USB RS-485 adapters); `rts` to have the kernel raise RTS while sending
  (Linux, UARTs with a separate driver-enable line).

On a multi-drop line every frame carries the destination and source addresses in two bytes before the packet.
The line has no arbitration, so a node waits until it has been quiet for three character times (at least
2 ms) plus a random share of that before sending; frames that still collide fail their CRC and are recovered
by the sessions. Set `rate=` to the share of the line this node may use.

**`stream`:** Kin's serial framing (COBS with a CRC) over another byte stream. Exactly one of:
- `-- COMMAND [ARGS ...]` — the rest of the line is a command; Kin talks to it over its stdin and stdout (its
  stderr goes to Kin's). One peer. When the command exits it is started again, after 1 s, doubling up to 30 s
  while it keeps failing.
- `connect=PATH` — a Unix socket to connect to. One peer; reconnects the same way.
- `listen=PATH` — a Unix socket to listen on (a stale socket file is replaced). Every connection is a peer, up
  to 256. `kin link PATH` joins its stdin and stdout to it, so `-- ssh HOST kin link PATH` on another node
  reaches this one through SSH.

With a command or `connect=`, `node=1..254` uses the same multi-drop addressing as `serial`, for a shared line
behind the stream (an RS-485 bus reached through a network serial server, for example).

`key-file` isn't supported yet. Unix sockets aren't available on Windows; commands are.

**`kiss`:** Kin over a packet radio TNC or software modem that speaks KISS (Direwolf, hardware TNCs, radios with a
built-in TNC), one packet per KISS data frame. The TNC does channel access (carrier sense and persistence). Exactly
one of:
- `device=PATH` (with `baud=N`, default `115200`) — a TNC on a serial port.
- `connect=HOST:PORT` — a TNC over TCP; Direwolf listens on port 8001. Reconnects after 1 s, doubling up to 30 s.

Also:
- `port=0..15` *(default `0`)* — the TNC port, on multi-port TNCs.
- `node=1..254` — this station's address when several Kin stations share the channel (the same addressing as a
  multi-drop serial line). Without it the link has one peer.

The MTU defaults to 500 bytes (what most TNCs accept in one frame) and the rate to 1200 bit/s; set both to match
the modem. Packets under 1280 bytes mean sessions use the classic key exchange, not the post-quantum one.
`key-file` isn't supported yet.

Kin always encrypts. Many countries forbid encryption meant to hide the content of amateur radio transmissions,
so on amateur bands Kin is likely not allowed; use it on licence-free bands or under licences that permit it. Check
your local rules.

**`ethernet` (Linux):** Kin packets carried directly in Ethernet frames with their own EtherType, one packet per
frame. Machines on the same switch or cable talk with no IP configuration at all. Every Kin machine on the segment
is a peer, found by broadcast; the MTU comes from the device and the default rate from its link speed.
- `dev=NAME` *(required)* — the network interface, e.g. `eth0`.
- `ethertype=0x0600..0xffff` *(default `0x88b5`, IEEE 802 local experimental)* — the EtherType of Kin's frames.

Raw sockets need `CAP_NET_RAW`: run as root, give the binary the capability
(`setcap cap_net_raw+ep $(which kin)`), or add `AmbientCapabilities=CAP_NET_RAW` to the service unit. Frames don't
cross routers. `key-file` isn't supported yet.

**`can` (Linux SocketCAN):** Kin packets cut into CAN frames; every node on the bus is a peer.
- `dev=NAME` *(required)* — the SocketCAN interface, e.g. `can0` (set its bit rates with `ip link` first).
- `node=1..254` *(required)* — this node's address on the bus; unique per bus.
- `fd=on|off` *(default `off`)* — send CAN FD frames. Both classic and FD frames are received either way, so
  classic-only nodes (ESP32's TWAI, for example) and FD nodes share a bus as long as FD nodes only send to FD
  nodes.
- `frame=8..64` *(default `64` with `fd=on`)* — data bytes per CAN FD frame: 8, 12, 16, 20, 24, 32, 48 or 64.
- `prefix=0..0x1fff` *(default `0x0b1`)* — the top 13 bits of every frame's 29-bit identifier, which mark Kin's
  frames on a bus shared with other traffic and set their priority (lower wins arbitration).

Frames use 29-bit identifiers `prefix ‖ destination ‖ source`; each carries one header byte, so a classic frame
moves 7 bytes of packet. Set `rate=` to what the bus actually carries for Kin: roughly half the nominal bit
rate on classic CAN, more with CAN FD's data phase. `key-file` isn't supported yet.

**`ble` (Linux):**
- `addr=XX:XX:XX:XX:XX:XX` *(required)* — Bluetooth LE MAC address of the target board.
- `addr-type=public|random` *(default `public`)* — the kind of address the board advertises.
- `psm=N` — the L2CAP channel's PSM, an LE dynamic PSM from `0x80` to `0xff` (decimal or `0x` hex).
