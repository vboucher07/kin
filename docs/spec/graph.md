# The Kin graph: topics, services, actions and time

> **Experimental.** This part can change in a 1.x minor version ([README §3](README.md#3-stability)).

The graph features listed in §17 have landed. The [capability token proposal](capabilities.md)
for §12 is still a draft. The microcontroller subset is described in §15.1.

The graph is how a set of devices (a robot, a lab, a house full of sensors) exchange typed data: topics that
publish values, services that answer requests, actions that run longer tasks, and a shared clock. It is meant
for the same uses as ROS 2's middleware, on every link Kin runs on, microcontrollers included.

## 1. Model

The graph adds no addressing, security or transport of its own. Each part is an existing Kin mechanism:

| Graph concept | Built from |
|---|---|
| A node that publishes or serves | one more destination on its identity, service name `kin.graph` (§4) |
| What a node offers | its **catalog**: content-addressed, its hash in the `kin.graph` announce (§4) |
| A robot, a lab, a fleet member | a **site** whose record lists its graph nodes, its time source and its types (§5) |
| A robot's internal buses | an **area** behind the robot's main computer (routing.md §6) |
| Subscribing | a session to the publisher's `kin.graph` destination (§6) |
| Delivery settings | stream, message deadline, urgency and minimum path rate, which sessions already have (§7) |
| Fan-out to many subscribers | sessions, **repeaters** and, on broadcast links, values sealed under a topic key (§8) |
| Same-machine transfers | a local path through shared memory, chosen by the node like any other path (§9) |
| Services and actions | requests on streams to `kin.graph`; an action is a service plus a topic (§10) |
| Time | a service of the site, trusted by its key (§11) |
| Permissions | capability tokens: `pub`, `sub`, `call`, `act` on graph resources (§12) |

Two rules carry over from the rest of Kin and are not relaxed:

- **Only endpoints read data.** Relays and repeaters forward and store values they cannot read (§8).
- **Every device runs the same format.** A microcontroller publishes and serves with the same wire format as a
  PC; §15 lists the subset it needs.

## 2. Names

A **topic** or **service** name is a path of 1 to 16 segments separated by `/`, at most 128 bytes in total.
A segment is 1 to 32 bytes of `a`–`z`, `0`–`9`, `_` and `-`, starting with a letter. Examples:
`arm/joint3/angle`, `camera/front/image`, `base/move_to`.

Names are relative to the node that offers them. A full reference is `<node or site>/<path>`, where the first
part is anything that resolves to a destination: an address, an alias, a site ID or a global name
(names.md). Within a site, `<path>` alone searches every graph node the site record lists.

**Patterns**, used only when searching catalogs (never on the wire): `*` matches one segment, `**` any number
of segments, including none. `arm/*/angle` matches `arm/joint3/angle`.

## 3. Types

Implemented: schemas, hashes and values in `kin_apps::types`, generated code on
`kin_net::graph::codec`, and the `kin types` command. Test vectors are in
[graph-vectors.txt](graph-vectors.txt), recomputed by `check.py`.

### 3.1 Schemas

A message type is defined in a schema:

```text
# A comment runs to the end of the line.
type arm.JointState
  const MODE_IDLE: u8 = 0
  stamp: time
  name: string<32>
  position: f32
  history: f32[<16]
  pose: geo.Pose

type geo.Pose
  xyz: f64[3]
  yaw: f32
```

A type starts with `type NAME` at the start of a line; its members follow on indented lines (spaces or tabs).
A schema may span several files; every type it uses must be defined in one of them.

**Names.**
- A type name is `package.Name`: one or more package segments, then the type's own name. It is at most
  128 bytes long.
  - A package segment: 1 to 64 bytes of `a`–`z`, `0`–`9` and `_`, starting with a letter.
  - The type's own name: 1 to 64 ASCII letters and digits, starting with a capital.
- A field name has the form of a package segment, except `self`, `super` and `crate`.
- A constant name: 1 to 64 bytes of `A`–`Z`, `0`–`9` and `_`, starting with a letter.
- A member name appears once per type; a type name once per schema.

**Field types.**
- **Scalars:** `bool u8 i8 u16 i16 u32 i32 u64 i64 f32 f64`.
- **`time`:** an `i64` of nanoseconds in site time (§11).
- **`string<N>`, `bytes<N>`:** at most `N` bytes. A `string` holds UTF-8.
- **`T[<N]`:** a sequence of at most `N` elements.
- **`T[N]`:** exactly `N` elements.
- **Other types**, by name.
- `T` above is any of these except an array or sequence: an array of arrays needs a named type in between.

Bounds are written in decimal with no leading zeros: from 1 to 2^32 − 1 for strings, byte strings and
sequences, and from 1 to 65 535 for fixed arrays. Every sequence has a bound, so a receiver knows the largest
message of a type before decoding it, and a microcontroller can size its buffers at compile time.

**Constants.** A constant has the form `const NAME: TYPE = VALUE`.
- Its type is an integer type or `bool`.
- Its value is a decimal integer in that type's range (no leading zeros, no `+`), or `true` or `false`.
- Constants are part of the type's hash, but not of its values.

A schema is refused if:
- it has more than 1024 types, or a type has more than 4096 members;
- types nest more than 32 deep (a type with only scalar fields has depth 1);
- a type has no fields;
- a type contains itself, directly or through other types;
- it names a type it doesn't define;
- any of the rules above is broken.

### 3.2 Type hash

A type's identity is the hash of its canonical form:

```text
type_hash = BLAKE2s("kin/type/1" ‖ canonical)[..16]
```

The canonical form is UTF-8 text listing the type and every type it uses:
- **Order:** the type itself first, then each type its fields name, depth first in field order, each type
  once (where it is first reached).
- **Each type:** `type NAME\n`, then one line per member in the order written:
  - a field: `  NAME: TYPE\n`;
  - a constant: `  const NAME: TYPE = VALUE\n`.

  Members are indented by two spaces, and there is a single space after each `:` and around `=`.
- **Field types** are written as in §3.1, without spaces.
- **Constant values:** integers in decimal, `bool` as `true` or `false`.
- Comments and blank lines are left out.

For the schema above, the canonical form of `geo.Pose` is `type geo.Pose\n  xyz: f64[3]\n  yaw: f32\n`.

Two schemas that describe the same layout under different names are different types. Changing a type means
a new hash. A subscriber learns about the change when the catalog's type hash stops matching, never by
decoding garbage.

### 3.3 Encoding

A value is encoded field by field, in order, with no padding:
- **Integers and floats:** little-endian at their natural size. `time` is encoded like `i64`.
- **`bool`:** one byte, 0 or 1.
- **`string<N>`, `bytes<N>` and `T[<N]`:** `len:varint` (wire.md §2), then that many bytes or elements.
- **`T[N]`:** its `N` elements, with no length.
- **A field of another type:** that type's encoding, inline.

A decoder refuses:
- a length over the bound;
- a `bool` other than 0 or 1;
- a `string` that isn't UTF-8;
- input that ends inside a field;
- any trailing bytes.

Large payloads (images, point clouds) are `bytes<N>` at the end of a type, so a reader can use them where they
lie in the received buffer or in shared memory (§9) without copying. Generated code does this for every
string, byte string and sequence.

### 3.4 ROS message files

`kin types ros` reads ROS 2 `.msg` files and writes a Kin schema with one type per ROS type, with the same
fields in the same order.

| ROS | Kin |
|---|---|
| `bool`, `byte`, `char` | `bool`, `u8`, `u8` |
| `int8` … `uint64`, `float32`, `float64` | `i8` … `u64`, `f32`, `f64` |
| `string`, `string<=N` | `string<S>`, `string<N>` |
| `T[N]`, `T[<=N]`, `T[]` | `T[N]`, `T[<N]`, `T[<Q]` |
| `uint8` or `byte` sequences | `bytes<…>`: the same encoding, read in place |
| `pkg/Type`, `Type`, `Header` | `pkg.Type`, `<own package>.Type`, `std_msgs.Header` |
| `builtin_interfaces/Time`, `Duration` | the types of the same name: `sec: i32`, `nanosec: u32` |

- **Bounds:** `S` and `Q` are the bounds given on the command line (`--max-string`, default 256;
  `--max-sequence`, default 1024). They are part of the type hash.
- **Defaults and constants:** defaults are ignored. Constants of integer and `bool` types are kept, others are
  dropped with a warning.
- **Refused:** `wstring`.

The ROS 2 bridge (§14) uses the same mapping, so a ROS type and its Kin type correspond one to one.

## 4. Graph nodes and catalogs

Implemented: `kin_net::graph::catalog` and `control` (`no_std`), and `kin_std::graph` over sessions.

A node that publishes topics or offers services adds the destination `kin.graph` to its identity: one
destination however many topics it has, so announces stay small.

**Fields.** Catalogs and the control messages of §6 are made of fields shaped like names.md §1's,
`id:varint len:varint value[len]`, but with wire.md §2 varints, like the rest of the graph:
- unknown ids are skipped;
- an integer field holds one varint and nothing else;
- a hash or type field holds 16 bytes, and an address field 16 bytes;
- text is UTF-8.

The node's **catalog** lists everything it offers, one entry per field:

| Field | Id | Value |
|---|---|---|
| Topic | 1 | fields: `name` (1), `topic_id` (2), `type_hash` (3), `offer` (4, delivery settings, §7.1), `seal` (5: 0, 1 or 2, §8; absent is 0) |
| Service | 2 | fields: `name` (1), `service_id` (2), `request_type` (3), `reply_type` (4) |
| Action | 3 | fields: `name` (1), `service_id` (2), `goal_type` (3), `result_type` (4), `feedback_topic_id` (5) |
| Type schema | 4 | canonical schema text (§3.2), for types the node defines; optional |
| Repeated by | 5 | fields: `topic_id` (1), `repeater` (2, the repeater's `kin.graph` address) (§8.4) |

- **Required sub-fields:** every sub-field above is required except `offer` (absent means nothing stated) and
  `seal`.
- **Names** follow §2.
- **Ids:** `topic_id` is unique among a catalog's topics, and `service_id` among its services and actions
  together. They identify the entry on the wire (§6) and stay the same for as long as the entry exists.
- **Refused:** a catalog over 65 536 bytes, or one that breaks any of these rules, is refused as a whole.

The **catalog hash** is `BLAKE2s("kin/catalog/1" ‖ catalog)[..16]`, over the bytes as sent.

The `kin.graph` announce's app data is `1 ‖ catalog_hash`: 17 bytes, the first being the format. A reader
ignores anything a later version adds after the hash, and app data of another format. So the
hash propagates with the announce and changes whenever the catalog changes. A peer fetches the catalog over a
session (§6) only when it doesn't already have that hash, and can cache it by hash. A node re-announces as
soon as its catalog changes.

## 5. Sites as robots

A robot, a lab or any group of graph nodes that belong together is a **site** (names.md): a key of its own
whose signed site record lists the destinations that make it up. For the graph, the site record gains these
fields (names.md §16):

| Id | Field | Value |
|---|---|---|
| 11 | graph node | fields: `address` (1, the address of a `kin.graph` destination in the site), `role` (2, optional: one name segment, §2, such as `arm` or `base`); repeated |
| 12 | time source | the `kin.graph` address of the site's time source, which serves `kin/time` (§11) |
| 13 | types | the hash of the site's type bundle |

- **The type bundle** is every type of the site written as in its canonical form (§3.2), but each type only
  once and on its own: `type NAME` and its members, in type-name order.
- **Its hash** is `BLAKE2s("kin/types/1" ‖ bundle)[..16]` (`kin types bundle`).
- **Where the types come from:** a tool gets the types from the schema entries of the site's catalogs, and
  checks them against this hash.

The record is signed by the site key and goes where the site goes. Tools resolve a robot by name (an alias,
`arm1.lab.example`) to its site record, then to its graph nodes and their catalogs.

A robot's internal links (CAN, RS-485, serial) are best configured as an **area** whose boundary is the
robot's main computer. Announces from inside the robot then stay inside it, and only the robot's area is
visible to the fleet network.

## 6. The `kin.graph` session

A peer reaches a graph node by opening a session to its `kin.graph` destination, which is an ordinary Kin
session. The first bidirectional stream the peer opens is the **control stream**.

**Messages.** Each is `type:u8 ‖ len:varint ‖ body[len]`, with a body of at most 65 536 bytes. The body is
fields, except for `CATALOG`, whose body is the catalog itself. A message of an unknown type is ignored.

| Type | Direction | Body |
|---|---|---|
| 1 `CATALOG_GET` | peer → node | empty |
| 2 `CATALOG` | node → peer | the catalog (§4) |
| 3 `SUBSCRIBE` | peer → node | `topic_id` (1), `request` (2, §7), `token` (3, §12), `from_seq` (4, optional), `mode` (5, varint, §8.4: 0 values, the default; 1 repeat; 2 keys only) |
| 4 `SUBSCRIBED` | node → peer | `topic_id` (1), `granted` (2, §7), `topic_key` (3) and `epoch` (4) if sealed, `signer` (5) if `seal` 2, `type_hash` (6) (§8.2), `group` (7, 8 bytes) if offered by broadcast (§8.3), `origin` (8, 16 bytes) for a repeated topic (§8.4) |
| 5 `UNSUBSCRIBE` | peer → node | `topic_id` (1) |
| 6 `REFUSED` | node → peer | `topic_id` or `service_id` (1), `reason` (2, varint: 1 unknown, 2 not allowed, 3 delivery settings not met, 4 too many subscribers, 5 fell behind, 6 a value too large for the session, §9.3) |
| 7 `TOPIC_KEY` | node → peer | `topic_id` (1), `epoch` (2), `key` (3): a new topic key (§8) |
| 8 `CATALOG_CHANGED` | node → peer | `hash` (1): the new catalog hash; the peer fetches it if it cares |
| 9 `BROADCAST` | peer → node | `topic_id` (1), `hearing` (2, varint: 1 the peer hears the topic's group, 0 it stopped) (§8.3) |
| 10 `LOCAL_GET` | peer → node | empty (§9.1) |
| 11 `LOCAL` | node → peer | `path` (1, bytes) and `ticket` (2, 32 bytes), both or neither (§9.1) |

**Answers.**
- A node answers every `CATALOG_GET` with `CATALOG`, and every `LOCAL_GET` with `LOCAL`.
- It sends `CATALOG_CHANGED` on each open control stream when its catalog changes.
- It answers every `SUBSCRIBE` with `SUBSCRIBED` or `REFUSED`. A second `SUBSCRIBE` to the same topic on the
  same session replaces the first.
- It sends `REFUSED` unprompted when it ends a subscription: reason 1 when the topic leaves the catalog
  (or changes type), reason 5 when the subscriber fell behind (§7.2), reason 6 when a value is too large
  for its session (§9.3).

**Values** travel on unidirectional streams the node opens, one per value. A value stream starts with
`topic_id:varint ‖ seq:varint ‖ stamp:i64 LE`, followed by the encoded value (§3.3). For values sealed under a
topic key, the stream instead carries the sealed value (§8.2). `seq` counts up per topic from 0 and lets a
subscriber detect gaps.

A node sends a topic's values in `seq` order, so their stream IDs follow it. A subscriber of an "every
value" topic hands a value on once every lower stream ID from the node has arrived or been reset; the
transport reports every reset message (transport.md §3), so nothing sent earlier can still come.

How each value stream is sent (reliably, with a deadline, at which urgency) follows the delivery settings
granted for that subscription (§7).

Requests to services and actions use their own bidirectional streams (§10), not the control stream.

## 7. Delivery settings

### 7.1 Settings

A topic's catalog entry carries what the publisher **offers**. A subscriber's `SUBSCRIBE` carries what it
**requests**. The node answers with what it **granted**, or refuses with reason 3. Each set is fields:

| Field | Id | Meaning |
|---|---|---|
| Reliability | 1 | 0 every value, in order; 1 latest value only |
| Deadline | 2 | ms: a value not delivered by then is dropped (0: none) |
| Urgency | 3 | 0–7, as for messages (transport.md §3) |
| Rate | 4 | expected values per second (offer); the most the subscriber wants (request) |
| Minimum path rate | 5 | bit/s the subscriber needs; used in the session handshake |
| History | 6 | values the publisher keeps to send to a new subscriber (offer); values wanted (request) |
| Lifespan | 7 | ms after `stamp` when a value is stale and not sent, from history or repeaters |

### 7.2 How each setting is carried out

- **Every value, in order:** value streams are sent reliably and delivered to the application in `seq` order.
  A subscriber that falls too far behind (its unacknowledged value streams exceed the node's limit) is
  unsubscribed with `REFUSED` reason 5, rather than slowing the publisher.
- **Latest value only:** when a new value is published while an older value stream to the same subscriber is
  not yet fully acknowledged, the node resets the older stream with code 3 (**superseded**). A slow link then
  carries the newest reading, not a queue of old ones. This uses only stream resets (transport.md §3); code 3
  joins the transport's codes 1 and 2.
- **Deadline:** the value stream is sent as a message with that deadline (transport.md §3).
- **Urgency:** the message's urgency. Urgent topics go before bulk data on the same session, and on the
  lowest-RTT path when the session has two (multipath).
- **Rate:** a subscriber asking for fewer values per second than offered gets every n-th value
  (n = offered ÷ requested, rounded up). With "latest only", it gets at most one value per 1/rate seconds;
  values published in between are skipped.
- **Minimum path rate:** passed into the session handshake. A relay whose onward path is slower refuses at
  connect, as for any session (routing.md).
- **History and `from_seq`:** a new subscriber first gets up to `history` stored values, oldest first.

## 8. Fan-out

### 8.1 Unicast, the default

Each subscriber has its own session, and the node sends each value on each one. This needs nothing beyond §6,
and nobody but the publisher can produce a value a subscriber accepts. It suits a few subscribers or small
values.

### 8.2 Sealed values

For many subscribers, a topic's catalog entry can set `seal` to 1. The publisher then encrypts each value
once, under a **topic key**, and the same ciphertext goes to everyone:

```text
sealed = topic_id:varint ‖ epoch:varint ‖ seq:varint
       ‖ ChaCha20-Poly1305(key = topic_key[epoch], nonce = n(seq),
                           ad = node ‖ type_hash ‖ topic_id:u64 LE ‖ epoch:u64 LE,
                           stamp:i64 LE ‖ value) ‖ tag:16
       [‖ signature:64]   (seal 2)
```

- `n(seq)` is the session's nonce construction (README.md §2): `0x00000000 ‖ seq:u64 LE`.
- The AEAD is always ChaCha20-Poly1305, whatever each subscriber's session uses: one ciphertext goes to
  every subscriber, and every microcontroller has ChaCha20-Poly1305.
- `node` is the 16-byte address of the publishing node's `kin.graph` destination and `type_hash` the topic's
  type (§3). They bind a value to its node and type and, unlike the catalog hash, don't change when other
  entries of the catalog do, so stored and in-flight values stay valid.
- Topic keys are 32 random bytes. A node sends the current key and its epoch in `SUBSCRIBED` and new ones in
  `TOPIC_KEY`, always inside a session. A subscriber keeps the last few epochs' keys, and holds a value of a
  newer epoch for a short time while its key is on the way.
- A new epoch starts when a subscriber's permission ends (§12), and at least every 2^32 values. `seq` never
  repeats within a topic, so a (key, nonce) pair seals one value only. History sent to a new subscriber is
  sealed again under the current key, with the value's own `seq` and `stamp`.

Sealed values let three things deliver one ciphertext to many readers:

- **Broadcast links.** On an interface where every node hears every frame (UDP multicast on a LAN, a CAN
  bus, a LoRa or KISS channel), the publisher sends each sealed value once, to a group address derived from
  the topic, and every subscriber on the link receives it.
- **Repeaters** (§8.4) forward and store sealed values without being able to read them.
- **The last value** a repeater keeps for a sleeping publisher is a sealed value, so it stays end-to-end
  encrypted.

**Who can forge.** Every holder of a topic key can produce sealed values that other subscribers accept. For
that reason sealing is set per topic by the publisher, off by default. A topic whose values must come from the
publisher alone sets `seal` to 2. Each sealed value then also carries an Ed25519 signature over all the
bytes before it, by the node's signing key, which the node sends in `SUBSCRIBED` (`signer`). That costs about
one signature per value, which suits slow topics (commands, configuration) and not 1 kHz streams.

### 8.3 Broadcast links

On an interface where every node hears every frame (a LAN, a CAN bus, an RS-485 line, a LoRa or KISS
channel), a node can send a sealed value once for every subscriber on it.

**Group address.** Each topic of a node has one, the same on every link:

```text
group = BLAKE2s("kin/graph/group/0" ‖ node ‖ topic_id:u64 LE)[0..8]
```

`node` is the address of the node's `kin.graph` destination. Anyone with the catalog can compute it, and two
nodes' topics don't collide in practice.

**Packet.** A group value is a link-local control packet, hop sub-kind 6 (wire.md §9):

```text
[type 6 | 7][6][group 8][sealed value]
```

It is sent to every neighbour on the interface, as an announce is, and never forwarded. A link that can filter
in hardware may map the group onto its own addressing (a multicast MAC, CAN acceptance filters); Kin's own
links send it like any broadcast and the receiver drops groups it hasn't joined.

**Who gets values this way.** Only "latest only" subscriptions of sealed topics: a lost broadcast is not
resent, and for those topics the next value replaces it anyway.

1. A node offers broadcast to a subscriber whose session runs over a shared interface: `SUBSCRIBED` carries
   the topic's `group`. From then on, while the interface has such a subscriber, the node sends each value
   once as a group value on it, besides what it sends each subscriber in its session.
2. The subscriber joins the group on its endpoint. When it receives a group value of the topic that opens
   with the topic key, it sends `BROADCAST` with `hearing` 1, and the node stops sending it the topic's
   values in the session.
3. A subscriber that hears no value for 10 times the granted rate's period (2 s without a rate, and at least
   1 s) sends `hearing` 0, and gets its values in the session again.
4. A subscriber that hasn't confirmed after 16 group values, or said `hearing` 0, isn't counted any more when
   the node decides whether to broadcast on the interface (it is probably behind a relay, or out of range);
   it still gets its values in the session. After 10 s the node counts it again for another 16 group values,
   so a subscriber that can hear them again can confirm.
5. A value too large for the interface's MTU goes in the session to every subscriber.

The same value can arrive both ways while a subscriber switches; its sequence number tells the subscriber it
already has it.

### 8.4 Repeaters

A **repeater** is a graph node that subscribes to a sealed topic on behalf of others and offers it again,
passing each sealed value on unchanged. It never has the topic's keys: it forwards and stores values it can't
read. A microcontroller then sends each value once, to its repeater, however many subscribers there are.

1. **Listing.** The repeater's catalog lists the repeated topic under the **publisher's** `topic_id`, with its
   type and `seal`, so the sealed values (whose head and additional data hold that `topic_id`) pass through
   unchanged. A repeater can't repeat two topics with the same `topic_id`. The publisher's catalog may list it
   with a `repeated_by` entry (§4), and a site record may name it; subscribers pick a repeater or the
   publisher by path cost, as for any destination.
2. **The repeater's subscription.** It subscribes at the publisher with `mode` 1. The publisher answers
   `SUBSCRIBED` without the key and sends no `TOPIC_KEY` to it, and sends the values as to any subscriber
   (§7). `mode` 1 is refused (reason 2) for a topic that isn't sealed.
3. **Subscribing at a repeater.** A subscriber subscribes at the repeater as at any node. The repeater's
   `SUBSCRIBED` carries no key, but carries `origin`: the publisher's `kin.graph` address, and the publisher's
   `signer` for `seal` 2. The values open with `node` = `origin` (§8.2).
4. **Keys.** The subscriber gets the keys from the publisher itself, subscribing there with `mode` 2: the
   publisher answers `SUBSCRIBED` with the current key and sends `TOPIC_KEY` on each new epoch, but no values.
   That session is idle except when the key changes. A repeater refuses `mode` 2 (reason 2): the keys are the
   publisher's to give. Until capability tokens (§12), a publisher gives keys to any subscriber.
5. **History.** The repeater keeps the topic's history (its catalog entry's `history`) as the sealed values
   it received, and sends them to a new subscriber, oldest first. Values from before the current epoch open
   only with keys the subscriber still holds, so after a new epoch a new subscriber may refuse older ones.
6. **Lifespan.** The stamp inside a sealed value can't be read by the repeater, so it counts lifespan (§7)
   from when the value arrived.
7. **Broadcast.** A repeater's subscribers on a broadcast link get the values by broadcast as from any node
   (§8.3), under the repeater's own group address.

A repeater keeps its subscription at the publisher, subscribing again when the session ends. Unsealed topics
aren't repeated: a repeater would have to read them.

The store-and-forward mailbox (#48) is the same mechanism with one recipient: a sealed message stored by a
repeater until the recipient asks for it.

## 9. The local path

When a subscriber is on the same machine as the node, its values can skip the session: the node sends them
over a Unix socket, and large ones in shared memory the subscriber reads in place. This is the **local path**.
The node prefers it over any network path, including broadcast (§8.3). Linux only for now; elsewhere every
subscriber uses its session.

### 9.1 Finding it

- Each node listens on a `SOCK_SEQPACKET` Unix socket at `<dir>/<address>.sock`: `<address>` is the node's
  `kin.graph` address in hex, `<dir>` is `$XDG_RUNTIME_DIR/kin-graph`, or `<temp>/kin-graph-<uid>` without
  one. The directory has mode 0700; a node or client refuses one that another user owns or others can enter.
- A peer asks with `LOCAL_GET` on its control stream (§5). The node answers `LOCAL` with the socket's `path`
  and a random 32-byte `ticket` for this session, or with an empty body if it has no local path.
- The peer connects, checks that the socket's owner (`SO_PEERCRED`) is its own user, and sends `TICKET`. The
  node checks the same of the peer, takes the ticket (it works once), binds the socket to the session and
  answers `OK`. A ticket is good while its session lasts.
- From then on the session's subscriptions with `mode` 0 to topics the node publishes itself (not ones it
  repeats, §8.4) get their values, history included, on the socket, in order. Everything else stays in the
  session: control messages, keys, `REFUSED`.
- There is no encryption on the local path, as for loopback: only the node's user can reach the socket.
  Capability tokens (§12) are checked on `SUBSCRIBE` as for any session.

### 9.2 Messages

Each socket message is one of these:

| Type | Direction | Body |
|---|---|---|
| 1 `INLINE` | node → peer | `topic_id` varint, `seq` varint, `stamp` i64 LE, the value (the rest) |
| 2 `BUF` | node → peer | `topic_id` varint, `seq` varint, `stamp` i64 LE, `buf` u32 LE, `len` u32 LE |
| 3 `TICKET` | peer → node | `ticket` (32 bytes) |
| 4 `RELEASE` | peer → node | `topic_id` varint, `buf` u32 LE |
| 5 `OK` | node → peer | empty |

- **Values up to 16 KiB** go `INLINE`.
- **Larger values** go in buffer `buf` of the topic's pool: a `memfd` sealed against resizing and against
  later writable mappings (`F_SEAL_SHRINK`, `F_SEAL_GROW`, `F_SEAL_FUTURE_WRITE`), of which the value is the
  first `len` bytes. The first time the node sends a peer a buffer, the message carries its descriptor
  (`SCM_RIGHTS`); the peer maps it read-only and keeps the mapping for that `(topic_id, buf)`. When the node
  puts a new buffer in a slot, it sends the descriptor again.
- **Releasing:** a `BUF` value holds its buffer until the peer sends `RELEASE`. The node writes a buffer
  again only once every peer it was sent to has released it. A topic has at most 32 buffers; while all are
  held, a new value can't go on the local path: it is skipped for "latest only" subscribers, and an "every
  value" subscriber is refused with reason 5, as when the socket is full.
- A node sends without blocking. A full socket is handled the same way: skipped, or reason 5.

### 9.3 Size

A value in a session is one message, and the transport limits a message to the peer's stream window
(4 MiB by default). Values up to 32 MiB are allowed. One too large for a subscriber's session goes only on
the local path, and that subscriber is refused with reason 6.

**The API is the same either way.** A publisher borrows a buffer, fills it and publishes it. A subscriber gets
a read-only view. On the local path a large value is never copied; in a session the same bytes are
encrypted and sent. An application doesn't choose the path; the node does, as it chooses between Ethernet
and Wi-Fi.

## 10. Services and actions

**A service call** is a bidirectional stream of its own in the session to the node's `kin.graph`
destination, so calls run at once and never wait on topics. The session's first bidirectional stream is
its control stream (§5); every later one is a call. A client may call without ever using its control stream.

```text
request   service_id varint | token_len varint | token | body          (the stream's FIN ends it)
reply     status u8 | body                                              (the stream's FIN ends it)
```

- `token` is a capability token (§12), at most 1024 bytes; `token_len` 0 means none.
- The request's body is the request value. The reply's body depends on `status`:

  | Status | Meaning | Body |
  |---|---|---|
  | 0 | ok | the reply value |
  | 1 | unknown service | empty |
  | 2 | not allowed | empty |
  | 3 | bad request (the request couldn't be used, or names an unknown action) | empty |
  | 4 | failed | a UTF-8 reason |

- A node runs at most 16 calls of a session at once and answers more with status 4 (`busy`). It waits
  30 s for a request's FIN.

With early data (handshake.md), a first call to a node takes one round trip.

**An action** is a service plus a topic. A call to an action's `service_id` starts its body with an
`op:u8`:

| `op` | Request body after `op` | Reply value (status 0) |
|---|---|---|
| 0 goal | the goal value | `accepted u8` (1, or 0: refused) ‖ `action_id u64 LE` |
| 1 result | `action_id u64 LE` | `outcome u8` ‖ the result value, or for outcome 2 a UTF-8 reason |
| 2 cancel | `action_id u64 LE` | `running u8`: 1 if the action was running and is told to stop, else 0 |

- **Outcome:** 0 succeeded, 1 canceled (with the value the action returned when it stopped, which may be
  empty), 2 aborted.
- **Result:** the call waits until the action ends. A node keeps the outcomes of at least the last 64
  finished actions of each action, so a result call after the end still gets it; an `action_id` it neither
  runs nor keeps gets status 3.
- **Feedback:** published on the action's feedback topic (`feedback_topic_id`, §4), each value prefixed
  with the `action_id` (`u64 LE`). Subscribers filter on it.

No other mechanism is specific to actions.

## 11. Time

A site names one time source in its site record (§5): a graph node with a service named `kin/time` (§10).
Its authority comes from its key: a node trusts the time source its site record names, and no other.

```text
type kin.TimeRequest            type_hash 5c678ecf04b9b857918b294035f472dd
  sent_ns: i64                  (the caller's clock when sending; the source may ignore it)
type kin.Time                   type_hash 9ed4001259265e25a815ae137d0379bc
  ns: i64                       (the source's clock, nanoseconds since 1970)
  error_ns: u64                 (how far that clock may be from true time; 0 if the site's time is it)
```

- **Estimate.** A node makes several calls (8) and keeps the one with the lowest round trip, as NTP does.
  Its offset to the source is `ns − (sent + received) / 2` on its own clock, within `rtt / 2 + error_ns`.
- **Drift.** The error then grows by 100 ppm of the time since, the two clocks' drift at most. The node
  estimates again before the error passes the site's budget, by default 1 ms, and at least every 5 minutes.
- **Local clock.** A node measures time since the estimate on a monotonic clock, so a change to its system
  clock doesn't move site time. It doesn't change the system clock either; site time is its own estimate,
  exposed to applications through the API.
- `stamp` fields (§6, §3 `time`) are in site time. Values carry their sampling time, not their sending time.
- A microcontroller with no clock of its own uses the time the home node signs into its announces (#46),
  which is coarser (to the second). It marks its stamps as coarse in its catalog.

## 12. Permissions

Graph resources are grant resources ([capabilities.md](capabilities.md)), named `<site or node>/<path>` with
the patterns of §2:

| Action | Allows |
|---|---|
| `pub` | publishing to a topic (for repeaters: offering it again) |
| `sub` | subscribing, and receiving its topic keys |
| `call` | calling a service |
| `act` | sending goals to an action, and cancelling them |

A subscriber presents its grant in `SUBSCRIBE` (field 3, `token`), and a caller in its request
(`token_len ‖ token`, §10); an action's goals and cancels are calls. The field holds the encoded grant chain
of capabilities.md, at most 1024 bytes. A node that checks grants verifies the chain offline, one Ed25519
verification per link, and answers a missing grant, or one that doesn't cover the request, with `REFUSED`
reason 2 or call status 2 (not allowed).

Nodes don't check grants yet (#194). Until they do, a node reads the field and serves the request as if it
were absent, and access is set by an allow file of identities per node, like the other `kin` services. A
client may send a grant to any node: one that doesn't check grants ignores it, so a client doesn't need to
know which kind it talks to. Test vectors: `control.subscribe_grant`, `control.refused_not_allowed` and
`service.request` in `graph-vectors.txt`.

## 13. Tools

Everything in the graph is described by catalogs and type hashes, so the tools are generic:

| Command | Does |
|---|---|
| `kin graph [SITE]` | Lists graph nodes, topics, services and actions, from announces, site records and catalogs |
| `kin topic echo REF` | Prints decoded values (types from the catalog's schemas) |
| `kin topic hz REF`, `kin topic bw REF` | Rate and bandwidth of a topic |
| `kin topic pub REF VALUE` | Publishes a value written as text |
| `kin call REF REQUEST` | Calls a service |
| `kin action send REF GOAL` | Sends a goal and prints feedback and the result |
| `kin bag record PATTERN...`, `kin bag play FILE` | Records values with their stamps, plays them back as a publisher |

`kin.web` live pages (`--watch`) show a topic's latest values in a browser or in Retty, with no extra
service.

## 14. ROS 2 bridge

A bridge program runs as a ROS 2 node and as a Kin graph node:

- **Types:** it maps ROS types to Kin types through §3.4.
- **Topics:** for each topic in its configuration it subscribes on one side and publishes on the other, in
  either direction. It maps the delivery settings both ways:
  - reliable ↔ every value;
  - best effort with depth 1 ↔ latest only;
  - deadline and lifespan ↔ the same.
- **Services and actions:** these are bridged the same way.

ROS 2 programs then reach Kin devices (microcontrollers on CAN, sensors on LoRa, other robots over the
internet) with no change. A native ROS 2 middleware layer (`rmw_kin`) can come later, if the bridge is not
enough.

## 15. Microcontrollers

A microcontroller graph node implements:

- **Catalog and types:** a fixed catalog compiled into the firmware, with its hash computed at build time;
  types from generated `no_std` code.
- **Publishing:**
  - the control stream: `CATALOG_GET`, `SUBSCRIBE`, `UNSUBSCRIBE`;
  - unicast to a few subscribers (a compile-time limit), or one session to a repeater;
  - "latest only" with a one-value buffer per topic.
- **Sealing:** sealed values on broadcast links, which saves sending one copy per subscriber.
- **Services:** calls served from fixed buffers.

It doesn't implement repeaters, history beyond one value, the local path or `seal` 2 signatures at high
rates. Each implementation step states its flash and RAM cost in its PR, as #46 and #47 require.

### 15.1 `kin_net::graph::mcu`

`McuGraph` is the first step: a graph node in the `no_std` crate, with no heap, run from the firmware's
event loop. Its sizes are type parameters: topics, subscriptions, control streams, calls in progress, and
the buffer for one control message or call.

| Part | Implemented |
|---|---|
| Control stream | `CATALOG_GET`; `LOCAL_GET`, answered without a path; `SUBSCRIBE`; `UNSUBSCRIBE` |
| Subscriptions | unsealed topics, `VALUES` mode, no `from_seq`; refused with `DELIVERY` when the request can't be granted and `TOO_MANY` when the table is full |
| Delivery | rate (values closer than the granted rate are skipped), deadline and urgency; "latest only" through the transport's supersede key (the topic ID) |
| "Every value" | a subscriber whose value can't be sent is dropped with `REFUSED` `BEHIND` |
| Services | one bidirectional stream per call; the request is read to its FIN, then the firmware's handler writes the reply |
| Not yet | sealed topics and broadcast, history, the session to a repeater, actions, `from_seq` |

The node lets peers open `1 + CALLS` bidirectional streams and no unidirectional ones: the control stream,
and one stream per call in progress. The rest of each session's stream slots carry its values. With the
transport's default split (a quarter of the slots for the peer's bidirectional streams), a node with 4
slots per session would have no room for a call.

Cost on an ESP32-C6 (RISC-V, `opt-level = "s"`, LTO), against the same firmware without it, for one
topic, 4 subscriptions, 4 control streams, one call at a time and 512-byte buffers, plus the `kin/time`
service:

| | Added |
|---|---|
| Flash (code and constants) | 23.9 KB |
| `McuGraph` state | 5.6 KB of RAM |
| Node, for the second destination and 4 instead of 2 stream slots per session | 21.4 KB of RAM |

## 16. Open questions

- **Topic key renewal:** how often a new epoch is needed when subscribers come and go on a busy topic.
- **Value streams:** whether one stream per value is cheap enough on microcontrollers at high rates, or
  whether small values should use DATAGRAM frames when the topic is "latest only" with no deadline.
- **Schema evolution:** a hash change is a new type. Whether to define compatible extensions (fields added at
  the end) is left until there are users.
- **Time accuracy:** whether to use the link layer's timestamps (CAN, Ethernet hardware timestamps) to get
  below the millisecond.

## 17. Implementation issues

The implementation steps tracked by #47 are complete (#129–#138).

1. Typed messages: schema language, type hashes, encoding, generated Rust code, `.msg` import (§3)
2. Catalogs, `kin.graph` discovery and sites as robots (§4, §5)
3. Topics and delivery settings, including the superseded reset (§6, §7)
4. Fan-out: sealed values, broadcast links, repeaters; replaces the broker of #47 (§8)
5. The local path through shared memory (§9)
6. Services and actions (§10)
7. Site time (§11)
8. Tools: `kin graph`, `kin topic`, `kin call`, `kin action`, `kin bag` (§13)
9. ROS 2 bridge (§14)
10. Firmware: a microcontroller graph node (§15)

Permissions come from capability tokens (#46); the mailbox (#48) shares §8's sealed storage.
