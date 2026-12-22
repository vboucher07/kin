# Command line (`kin`)

A `kin` command uses the user daemon (`$XDG_RUNTIME_DIR/kin/daemon.sock`) or the system daemon
(`/run/kin/daemon.sock`) if one answers. Otherwise, or with `--no-daemon`, it opens its own UDP socket.

Commands for parts the specification lists as experimental ([§3](../../../spec/README.md#3-stability): areas
and the DHT, pairing, firmware updates, `kin tun`, the application services, sites and names, the graph,
grants and the mailbox) can change in a 1.x minor version. The rest are covered by semver from 1.0.0.

## Global options

```text
kin [GLOBAL OPTIONS] <COMMAND> [ARGS...]
```

| Option | Description |
|---|---|
| `--identity PATH` | Identity seed file (overrides `$KIN_IDENTITY`, config file, and default `~/.config/kin/identity`). |
| `--config PATH` | Load interfaces and settings from a `daemon.conf` file (replaces `--port`'s single UDP socket). |
| `--port P` | UDP port for unicast and broadcast when not using `--config` (default `4243`). |
| `--peer IP:PORT` | Also unicast announces to this peer (repeatable), for networks that block broadcast/multicast. |
| `--threads N` | `1` = single-threaded; `N ≥ 2` = 1 receive thread + `N - 1` node threads. |
| `--no-gso` | Disable Linux UDP GSO send batching. |
| `--gso-loopback` | Restrict UDP GSO to loopback peers only. |
| `--socket PATH` | Override daemon Unix socket path. |
| `--no-daemon` | Always bind interfaces directly instead of talking to a running daemon. |
| `--global` | Mark destinations hosted by this command as global (published in the DHT by the area boundary). |

## Identity, discovery & messaging

| Command | Description |
|---|---|
| `kin id new` | Generate a new 32-byte identity seed file (mode `0600`). |
| `kin id show` | Display public keys, post-quantum ID, and derived destination addresses (plus the daemon's if distinct). |
| `kin peers [--wait SECS]` | Wait (default 6 s) and list heard destinations, hops, link rates, and costs. |
| `kin alias list \| add\|set <NAME> <ADDR> \| rm <NAME>` | Manage `~/.config/kin/aliases`. |
| `kin listen [--name kin.files] [--dir DIR]` | Listen for messages, pings, and file transfers (written to `DIR`). |
| `kin msg <ADDR\|ALIAS> <TEXT>` | Send an authenticated, encrypted text message and wait for ack. |
| `kin send <ADDR\|ALIAS> <FILE> [--sessions N]` | Transfer a file with end-to-end verification. Uses 1 session under 64 MiB, or up to 3 parallel sessions above. |
| `kin ping <ADDR\|ALIAS> [early] [--count N]` | Measure RTT (default 5 pings). `early` tests 0-RTT early data in the first handshake packet. |
| `kin trace <ADDR\|ALIAS>` | Show every relay hop along the path: link rate, routing cost, queue delay, and per-hop RTT. |

## Daemon, pairing & network keys

| Command | Description |
|---|---|
| `kin daemon [--system] [--socket PATH] [--socket-mode OCTAL] [--pairable [--pair-code-file PATH]]` | Run the persistent routing daemon. `--system` reads `/etc/kin/daemon.conf`, uses `/var/lib/kin/identity`, and listens on `/run/kin/daemon.sock`. `--pairable` prints an 8-digit CPace pairing code when a configured `key-file` is missing. |
| `kin pair <CODE> [--device IP:PORT] [--wait SECS]` | Enroll a `--pairable` device on the LAN using its 8-digit code. |
| `kin status [--interval SECS]` | Show the daemon's interfaces, path table, and active relayed sessions with live rates. |
| `kin netkey new <FILE>` | Generate a 32-byte random network key (for `key-file=` or `dht-key`). |

## IPv6 TUN, forwarding & media

| Command | Description |
|---|---|
| `kin tun [--dev kin0] [--mtu 1377] [--idle 120] [--no-setup] [--no-dns] [--dns-port N] [--no-offload]` | Run the Linux IPv6 TUN bridge (`fd00::/8`, MTU 1,280 to 1,377 B, default 1,377 B, optional local DNS for global names). On Linux the TUN device uses segmentation offload (64 KB TCP packets per read and write) when the kernel allows it; `--no-offload` turns it off. |
| `kin tun addr [ADDRESS]` | Print this node's (or a given destination's) Kin `fd00::/8` IPv6 address. |
| `kin serve-forward [--allow-file PATH]` | Serve `kin.forward` (default-deny `~/.config/kin/forward_allow`). |
| `kin forward [--aliases PATH] (-L\|-U [bind:]lport:<addr\|alias>:host:port)...` | Forward local TCP (`-L`) or UDP (`-U`) ports through a peer's `kin.forward`. |
| `kin socks [--listen 127.0.0.1:1080] [--aliases PATH]` | Local SOCKS5 proxy for `<addr\|alias>.kin` names only. |
| `kin serve-files --dir DIR [--allow-file PATH]` | Serve a directory over `kintv.files` for the `kintv` media player (default-deny `~/.config/kin/files_allow`). |
| `kin pipe send <ADDR\|ALIAS> [--deadline MS] [--keyframe-deadline MS] [--bulk FILE] [--min-rate RATE] [--reconnect]` | Read MPEG-TS video from stdin and transmit with per-frame deadlines. |
| `kin pipe recv [--name kin.pipe] [--reconnect]` | Receive live MPEG-TS frames and write to stdout. |

## Web, sites & global names

| Command | Description |
|---|---|
| `kin serve-http --to HOST:PORT [--allow-file PATH] [--open]` | Expose a local HTTP app at `kin://<node>/` over `kin.http`. |
| `kin serve-web --dir DIR [--allow-file PATH] [--open] [--site RECORD] [--zone ZONEDIR]` | Serve compiled RWP pages over `kin.web`. |
| `kin fetch <kin://node/path> [--out FILE] [--aliases PATH] [--watch] [--event NAME[=VALUE]]...` | Fetch from `kin.web` (falling back to `kin.http`), or subscribe live with `--watch`. |
| `kin web build <SRC> [--out DIR]` / `kin web show <FILE.rwp>` | Compile `.rwt` pages and themes to RWP, or inspect an RWP document. |
| `kin web dashboard [--open] [--allow-file PATH]` | Serve a live reactive node-status page (`kin fetch --watch kin://<node>/`). |
| `kin site new\|sign\|show\|txt ...` | Manage site keys, signed site records, key rotations, and `_kin` DNS TXT formatting. A record can list the site's graph nodes, time source and type bundle ([the graph](../concepts/graph.md#a-robot-as-a-site)). |
| `kin zone ...` | Manage global name registries, grants, handovers, recovery/cancellation requests, zone logs, and root lists (`init`, `grant`, `handover`, `submit`, `tick [--every SECS]`, `list`, `scripts`, `handover-sign`, `recover-sign`, `cancel-sign`, `root`, `root-sign`, `root-show`, `install-root`, `key`). |
| `kin zone claim-sign <NAME> --key KEYFILE (--dns \| --number [--code CODE])` / `kin zone send <FILE>` | Claim a name by proving control of the same DNS name (`_kin` TXT record) or phone number (a code the registry texts), and send claims, recoveries or cancels to their zone. |
| `kin zone watch <ZONE> [LABEL...]` / `kin zone heads` | Read a zone's whole log and check it against its signed head (a monitor); list the zone heads kept and any forks seen. |
| `kin resolve <NAME> [--service S]` | Resolve a global name through its signed grants and logs. |
| `kin dial <DIGITS> [--home tel.ca] [--names-only]` | Map a phone number to its global names and resolve `call` endpoints. |
| `kin emergency` | Resolve the local area's advertised emergency service. |

## Areas, DHT, firmware & diagnostics

| Command | Description |
|---|---|
| `kin area new <KEYFILE>` / `area cert <KEYFILE> <NODEKEY> [--days N] [--out FILE]` / `area pq ...` / `area show [CERTFILE]` | Create area keys, classical and hybrid post-quantum boundary certificates, and inspect area configuration. |
| `kin dht status` / `dht lookup <ADDR> [--wait SECS]` / `dht get-site <SITE-ID>` | Inspect a boundary's Kademlia DHT state and resolve global destinations or sites. |
| `kin fw config\|sign\|push\|info\|screen\|reboot\|recovery ...` | Configure microcontroller boards, sign hybrid Ed25519 + LMS `.knfw` images, push OTA updates, view telemetry/OLED screen, and trigger reboots. |
| `kin link <SOCKET>` | Join stdin and stdout to a `stream` interface's `listen=` socket: the far end of `iface NAME stream -- ssh HOST kin link SOCKET`. Exits when either side closes. |
| `kin types check\|canonical\|bundle\|gen\|decode <SCHEMA>...` / `types ros <PATH>... [--max-string N] [--max-sequence N]` | Graph message types ([`graph.md`](../../../spec/graph.md) §3): check a schema and print each type's hash and largest size, show a type's canonical form, print the hash of all the types (for a site record's `types` line), generate Rust code (`--out FILE`), decode a value given in hex, or convert ROS 2 `.msg` files to a schema. |
| `kin graph [NODE] [--site FILE\|SITE-ID] [--duration SECS]` | List graph nodes (all heard, one, or a site's) with their topics, services and actions; type names come from the catalogs' schemas ([the graph from the command line](../getting-started/graph-cli.md)). |
| `kin topic echo\|hz\|bw NODE/TOPIC [--limit N] [--latest] [--history N] [--hex]` | Print a topic's decoded values, its rate, or its bandwidth. `echo --watch [--open] [--allow-file PATH]` serves the latest values as a `kin.web` live page instead. |
| `kin topic pub TOPIC TYPE VALUE [--rate HZ] [--limit N] [--latest] [--history N]` | Publish a value written as text, as a graph node with that one topic (the type from `--types FILE`). |
| `kin call NODE/SERVICE REQUEST` / `kin action send NODE/ACTION GOAL [--cancel-after SECS]` | Call a service, or run an action and print its feedback and outcome; requests and goals are text. |
| `kin bag record NODE/PATTERN... --out FILE [--duration SECS] [--limit N]` / `bag play FILE [--speed X] [--loop] [--restamp] [--delay SECS] [--node NODE]` / `bag info FILE` | Record topics' values with their stamps, play them back as a graph node, or summarize a recording. |
| `kin dump <FILE.pcap> [--udp-port P] [--label-len N] [--hex] [--max N]` | Decode clear-text Kin headers, announces, handshakes, and labels from a pcap capture. |
| `kin bench [--conns N] [--size MiB] [--threads N] [--client-threads N] [--relay]` | In-process loopback throughput benchmark. |

## Offline grants

A protected listener maps a name to a fixed destination. It accepts only signed
grants for that name, transport, listener and authenticated client. Legacy
requests (including SOCKS) are denied. Use a separate configuration for the
allow-file mode. Token mode authenticates the holder via its session static
key and does not enforce the optional PQ pins from an allow file.

Use existing identity files or create each with `kin --identity FILE id new`.
From `kin --identity FILE id show`, take the server's `kin.forward` address as
`$AUDIENCE` and the issuer and client's public keys as `$ISSUER` and `$CLIENT`.
The examples assume separate machines. Transfer only the resulting grant and
list files to their respective recipients. Use a new output filename each time.

On the issuer, give the client one hour of TCP access and no delegation rights.

```sh
until_time=$(($(date +%s) + 3600))
kin --identity issuer token issue "$AUDIENCE" "$CLIENT" forward:camera tcp "$until_time" 0 --out camera.cap
kin --identity issuer token revocations 1 --out initial.list
```

On the server, keep the list directory private to the administrator. Provision
a signed list even when no serials have been revoked.

```sh
kin token install lists initial.list
kin --no-daemon --identity server serve-forward --issuer "$ISSUER" --revocations lists --grant camera=tcp@127.0.0.1:8080
```

On the client, inspect the grant and listen on local TCP port 8096. The grant
provides the destination address and rule name. For UDP use `-U` with a UDP
grant. Repeat `--grant` for other names. Protocols are `tcp`, `udp` or `tcp,udp`.

```sh
kin token inspect camera.cap
kin --no-daemon --identity client forward --token camera.cap -L 8096
```

To delegate, start with depth 1 or greater. The current holder runs
`kin --identity client token narrow camera.cap "$NEXT" forward:camera tcp "$until_time" 0 --out child.cap`
on a parent with remaining depth. Set `$NEXT` to the next holder's public key.
Each link decreases the depth, keeps or reduces scope and cannot extend expiry.
Expiry is exclusive Unix seconds. Zero means no expiry. Only chains with all
expiries zero work without trusted time. Inspection checks signatures and
delegation, leaving trust, time, holder and list checks to the listener.

Install a list for every signer, including intermediate delegates. To revoke,
use the serial printed by the issuer or shown by inspection. Sign the complete
list with `kin --identity issuer token revocations 2 --out next.list "$SERIAL"`
and transfer it to the server for `kin token install lists next.list`. Increase
the generation and retain all revoked serials on subsequent updates. Missing
lists deny access. The server checks active flows about every 250 ms. Offline
servers learn of revocations only after installation, so prefer short expiries.

For device provisioning, `kin --identity home token clock SEQUENCE --out time.bin`
exports a signed time announce. Use increasing sequence numbers and account for
delivery delay and clock error before relying on the sample.

## Offline mailbox

A home daemon can hold small encrypted messages for a device while it sleeps.
The sender needs the recipient's public key, the home service address and a
deposit grant. The recipient only needs its own identity and the trusted home
address. Both clients must use an identity file matching their network session.

Run `kin --identity FILE id show` on each machine. Exchange the following
public values over a trusted channel. Keep the identity files private.

| Variable | Value |
|---|---|
| `MAILBOX` | Home's `kin.mailbox` address |
| `ISSUER` | Grant issuer's public key |
| `SENDER` | Sender's public key |
| `RECIPIENT` | Recipient's public key |
| `INBOX` | Recipient's `inbox` address, independent of its service address version |

On the issuer, give the sender one day to deposit mail to this inbox.
Transfer `send.cap` to the sender and `initial.list` to the home. For an
existing issuer use the current [revocation list](#offline-grants).

```sh
kin --identity issuer token issue "$MAILBOX" "$SENDER" "mailbox:$INBOX" deposit $(($(date +%s)+86400)) 0 --out send.cap
kin --identity issuer token revocations 1 --out initial.list
```

On the home, use dedicated private directories and enable the mailbox at startup.

```sh
kin token install lists initial.list
kin --identity home daemon --mailbox spool --issuer "$ISSUER" --revocations lists
```

The default limits are 64 MiB per inbox and 8 MiB per authenticated sender
within that inbox. Override them with `--quota BYTES` and `--sender-quota BYTES`.
The limits count sealed values. Allow additional disk space for metadata and
filesystem blocks. The home sees routing, time, size and grants but cannot
decrypt the payload. Revocation stops new deposits. Stored messages remain
until acknowledgment or expiry.

On the sender, send a 1–768 byte file. Choose an absolute expiry in Unix
seconds up to seven days ahead. The example keeps the message for an hour.

```sh
kin --no-daemon --identity sender send --mailbox "$MAILBOX" "$RECIPIENT" command.bin --token send.cap --expires $(($(date +%s)+3600))
```

On the recipient, ask for mail on wake.

```sh
kin --no-daemon --identity recipient mail "$MAILBOX" --out inbox
```

Use a private local directory on a filesystem that supports hard links.
Pickup verifies the sender signature and writes `SENDER-DIGEST.mail` before
acknowledgment. Unreadable or expired boxes are saved encrypted as
`DIGEST.rejected`. A lost acknowledgment can cause redelivery. Keep the
digest when processing a message and check the sender before taking action.
