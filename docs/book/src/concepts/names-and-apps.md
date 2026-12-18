# Names and applications

## Names

Addresses are 32 hex characters, which people cannot remember or read out. Kin has three ways to name a
destination. Each one resolves to keys, never to a network location.

### Aliases

`kin alias add <name> <address>` stores a name in `~/.config/kin/aliases`. Aliases are local to one machine and
need no lookup. Commands accept an alias wherever they take an address, and `kin socks` accepts
`<alias>.kin`.

### Site records

A *site* is a key of its own (`kin site new`) that signs a *site record*: the list of destinations that serve
the site, its services, and optionally a display name. The site ID is the hash of the site key, so a site can
move to other servers or rotate their keys without changing its ID. Records are published in the DHT, served
by the site's own nodes, and can be pointed to from DNS with a `_kin` TXT record (`kin site txt` prints it).

`kin://<site-id>/` or `kin://<domain>/` URLs resolve through site records.

### Global names

Global names look like domain names (`olimpico.ca`, `alice.montreal.qc.ca`) and are granted downward:

- A *root list*, signed by k of n keyholders, names the top-level zones and their keys.
- Each zone's registry signs *grants*: "this label belongs to this key until this date".
- The holder of a name publishes its own site record, which names the grant back. Neither side can claim a
  name alone.
- Every grant goes into the zone's append-only log (a Merkle tree, like Certificate Transparency). Clients keep
  the latest signed log head of each zone, check new heads against it, and refuse a zone that shows two
  different histories.
- Clients remember the key they last saw for a name and warn when it changes outside a recorded handover.

A name can also be given a recovery key that can move it to a new key after a 7-day delay, during which the
current key can cancel. Missed renewals have a 90-day grace period.

Names whose first label is digits, in `tel` zones (`5145551234.tel.ca`), map phone numbers to names;
`kin dial` looks them up. `911` and `112` are not looked up as names: `kin emergency` asks the local area
which service answers.

`kin tun` can answer DNS queries for global names with the node's `fd00::/8` address, so programs that use the
system resolver can connect by name. Other names are passed to the normal resolver.

Labels may use any script, checked with Unicode UTS #39: a label cannot mix scripts, and a registry refuses a
label that looks like an existing one.

Grants, logs, recovery and lookups are implemented. There is no real root list yet, so global names do not
resolve outside a test setup. The formats and the rules a client checks are in
[the specification](../spec/overview.md) (`names.md`).

Limits of the design:

- Grants are public. The log that keeps registries honest also shows every name.
- Before a client has pinned a name's key, it trusts the chain of registries above that name.
- A registry can still refuse names, reassign expired ones, or follow a court order; that is each zone's policy.
- Look-alike checks cover confusable characters, not names like `amazon-support.us`.
- Programs that insist on `https` cannot use names over `kin tun` without a local certificate authority.
- A network cut off from the rest cannot resolve names it has never seen.

## Applications

These services come with `kin`. Each is a destination with its own address.

| Service | Commands | Description |
|---|---|---|
| `kin.files` | `kin listen`, `kin send`, `kin msg`, `kin ping` | Messages, ping, and file transfer. A file is written to a `.part` file, checked for length, then renamed. |
| `kin.ip` | `kin tun` | IPv6 over Kin on Linux. Each node gets an `fd00::/8` address derived from its Kin address. |
| `kin.forward` | `kin serve-forward`, `kin forward`, `kin socks` | TCP and UDP port forwarding, like `ssh -L`, and a SOCKS5 proxy for `.kin` names. |
| `kin.http` | `kin serve-http`, `kin fetch` | Serves an existing local HTTP application over Kin. |
| `kin.web` | `kin web build`, `kin serve-web`, `kin fetch` | Pages compiled from `.rwt` templates to a binary format (RWP), with live updates (`--watch`). |
| `kin.pipe` | `kin pipe send`, `kin pipe recv` | Live MPEG-TS video with per-frame deadlines and a minimum path rate. |
| `kin.fw` | `kin fw ...` | Microcontroller boards: status, screen mirror, configuration, signed firmware updates. |
| `kintv.files` | `kin serve-files`, `kintv` | Browsing and playing video files from another node in the `kintv` player. |

The server commands (`serve-forward`, `serve-files`, `serve-http`, `serve-web`, `web dashboard`) only accept
peers whose keys are listed in their allow file, unless started with `--open`.
