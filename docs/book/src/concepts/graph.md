# The graph: typed topics for robots and devices

The graph is how programs and boards on a Kin network publish typed data, such as sensor readings, joint
angles or camera frames, and find each other's data. The design is in
[`docs/spec/graph.md`](https://github.com/vboucher07/kin/blob/main/docs/spec/graph.md). This page covers
the parts implemented so far: typed messages, catalogs, publishing and subscribing over sessions, and
grouping a robot's nodes as a site.

## Typed messages

Every value on the graph has a type, written in a schema file:

```text
type arm.JointState
  const MODE_IDLE: u8 = 0
  position: f32
  velocity: f32
  name: string<32>
  history: f32[<64]
```

Strings, byte strings and sequences always have a maximum length (`string<32>`, `bytes<1024>`,
`f32[<64]`). So every type has a largest encoded size, known before anything is sent, which is what lets a
microcontroller receive a value into a fixed buffer.

A type's **hash** identifies it on the network: it is taken over the type and every type it uses, written
in one canonical way. Two programs agree on a type exactly when the hashes match, whatever the type is
called in each program's source.

`kin types` works with schema files:

| Command | Does |
|---|---|
| `kin types check arm.kin` | parses the schemas and prints each type's hash and largest size |
| `kin types gen arm.kin --out src/arm.rs` | generates Rust types that compile without `std` and read strings and sequences in place |
| `kin types decode arm.kin arm.JointState <HEX>` | decodes a value without generated code |
| `kin types ros JointState.msg` | converts ROS 2 `.msg` files to a schema, with bounds for unbounded fields |
| `kin types bundle *.kin` | the hash of all the types together, for a site record (below) |

## Graph nodes and catalogs

A program or board that publishes topics adds one destination, `kin.graph`, however many topics it has.
That destination's **catalog** lists its topics, services and actions, each with a name, a type hash and
the delivery it offers. The catalog's hash travels in the destination's announces. A peer fetches a
catalog over a session only when it sees a hash it doesn't already have, and keeps catalogs by hash, so an
unchanged catalog is fetched once. When a node's catalog changes, it re-announces at once and tells every
peer with an open session.

In Rust, `kin_std::graph::GraphNode` hosts a node and `CatalogCache` fetches and keeps catalogs:

```rust
let node = GraphNode::new(&endpoint, catalog_bytes)?;
std::thread::spawn(move || node.run());

// On another machine:
let cache = CatalogCache::new(Some(cache_dir));
let catalog = cache.catalog(&endpoint, &node_address, timeout)?;
```

## Publishing and subscribing

A subscriber opens a session to a node's `kin.graph` destination and subscribes to a topic by its ID from the
catalog. The node sends each value as one message: the topic ID, a sequence number, the time the value was
taken, then the encoded value.

```rust
// Publisher: one handle per topic.
let joint = node.publisher(3)?;
joint.publish(&encoded)?;            // or publish_typed(&value), checked against the topic's type

// Subscriber.
let mut client = GraphClient::connect(&endpoint, &node_address, timeout)?;
let granted = client.subscribe(3, &Delivery::default(), timeout)?;
while let Some(v) = client.recv(timeout)? {
    let state: JointState = v.decode()?;
}
```

A topic's catalog entry says what delivery its publisher offers. A subscriber asks for what it needs, and
the node grants the subscriber's request where it can, or refuses the subscription:

| Setting | Effect |
|---|---|
| Reliability | **every value**, in order; or **latest only**: when a newer value is ready before an older one is delivered, the older one is abandoned, so a slow link carries the newest reading rather than a queue of old ones |
| Deadline | a value not delivered within this time is abandoned |
| Urgency | 0–7, as for any message: urgent topics go before bulk data on the same session |
| Rate | a subscriber asking for fewer values per second than the topic has gets every n-th value ("latest only": at most one per period) |
| History | how many stored values a new subscriber gets first, oldest first |
| Lifespan | how long after it was taken a stored value is still sent to a new subscriber |

A subscriber of an "every value" topic that falls too far behind (1024 values queued at the publisher) is
dropped rather than allowed to slow the publisher; `GraphClient::ended` reports it. A subscriber of a
"latest only" topic is never dropped for being slow; it just gets fewer values.

Measured with the `graph_pingpong` example (`crates/kin-std/examples`), one value published and echoed
straight back, 32-byte values, between two machines on the same gigabit LAN:

| Rate | Round trip, median | Round trip, 99th percentile | CPU per value, each side |
|---|---|---|---|
| 100 Hz | 220 µs | 450 µs | 80–120 µs |
| 1 kHz | 140 µs | 220 µs | 50 µs |

A plain `ping` between the same two machines takes at least 116 µs. The CPU time counts everything a
process did, sending and receiving included, so at 100 Hz the fixed cost of the threads waiting between
values weighs more.

## Sealed topics

By default the node sends each value to each subscriber on its own session. A topic whose catalog entry
sets `seal` to 1 is **sealed** instead: the node encrypts each value once, under a topic key it hands to each
subscriber inside the session, and every subscriber gets the same bytes. That is what lets one value go
out once on a broadcast link, or be kept by a repeater that can't read it (both below).

Every holder of a topic key could also seal values the other subscribers would accept. A topic whose values
must come from the node alone sets `seal` to 2: each value is then also signed by the node, and subscribers
check the signature. A signature costs far more than the encryption, so this suits commands and
configuration rather than fast sensor streams.

```rust
// After a subscriber's permission ends, so it can't read later values:
let epoch = publisher.new_epoch()?;
```

`new_epoch` gives the topic a fresh key and sends it to the current subscribers only. The node also starts a
new epoch on its own every 2^32 values. `GraphClient::refused_values` counts sealed values that failed their
check (wrong key, signature or bytes).

## Broadcast links

On a link where every node hears every frame (a LAN, a CAN bus, an RS-485 line, a LoRa or KISS channel), a
sealed "latest only" topic goes out once per value for all its subscribers on that link, as a link-local
packet addressed to the topic's group. Nothing needs configuring:

1. A subscriber whose session runs over such a link is offered the topic's group in `SUBSCRIBED`, and its
   endpoint joins it.
2. The node sends each value once to the group on that link, and still in each subscriber's session.
3. When a subscriber has received a group value, it tells the node, which then stops sending it the values
   in its session.
4. A subscriber that hears nothing for 10 periods of its rate (2 s without one) says so and gets its values
   in its session again. The node offers the group values again 10 s later.

"Every value" topics never go this way: a lost broadcast isn't resent. `Publisher::broadcast_subscribers`
says how many subscribers get a topic by broadcast. It works the same for apps that reach Kin through
the daemon.

## Repeaters

A small publisher, such as a sensor board on a radio link, shouldn't send each value once per subscriber. A
**repeater** subscribes to its sealed topics and offers them again: the board sends each value once, to the
repeater, and the repeater sends it on to everyone else, sealed and unchanged.

```rust
// The repeater's catalog lists the topic under the publisher's topic ID, type and seal.
let repeater = GraphNode::new(&ep, catalog)?;
repeater.repeat(&board_address, topic_id, Duration::from_secs(10))?;
```

The repeater never has the topic's keys. Its subscribers subscribe at the repeater as at any graph node, and
`GraphClient` fetches the keys from the publisher on its own, with a small subscription there that carries
only keys. The repeater keeps the topic's history, still sealed, so a new subscriber can catch up while the
board sleeps. Only sealed topics are repeated.

## On one machine

When a subscriber runs on the same machine as the graph node, its values skip the session. The node sends
them over a Unix socket, and values over 16 KiB go in shared memory that the subscriber maps read-only and
reads in place: a camera frame is never copied, whatever its size. Nothing changes in the API; `GraphClient`
asks the node for the socket when it connects, and `is_local()` says whether it got one. Linux only for now;
on other systems, and with `KIN_GRAPH_LOCAL=0`, every subscriber uses its session.

To publish without a copy, borrow a buffer from the topic, fill it, and publish it:

```rust
let mut frame = camera.loan(1920 * 1080 * 3)?; // shared memory when local subscribers need it
capture_into(&mut frame);
camera.publish_loan(frame)?;
```

A received value's `data` is then a view of that memory, released when the value (and every clone of it) is
dropped. The topic keeps at most 32 buffers: a subscriber holding all of them misses "latest only" values
until it lets one go, and is dropped from an "every value" topic.

A value in a session can be up to 4 MiB (the transport's default message window); values up to 32 MiB are
allowed, and larger ones go only on the local path. A subscriber in a session is refused with reason 6
("too large") rather than missing them silently.

Measured with the `graph_frames` example (30 values a second for 10 s, two processes on one machine):

| Value | Path | Received | Latency, median | CPU per value, both processes |
|---|---|---|---|---|
| 4 MB | session over loopback | 213 of 300 | 35.7 ms | 10.7 ms |
| 4 MB | local | 300 of 300 | 63 µs | 0.15 ms |
| 6.2 MB (1080p, RGB) | local | 300 of 300 | 60 µs | 0.15 ms |
| 24.9 MB (4K, RGB) | local | 300 of 300 | 62 µs | 0.15 ms |

In a session, "latest only" drops a value when the next one is ready before it has been delivered, which is
why 87 of the 4 MB values never arrived.

## Services and actions

A **service** answers requests: each call is a stream of its own in the session, so calls run at once and
don't wait on topics. A node answers with a handler that gets the encoded request and returns the encoded
reply, or why not:

```rust
node.serve_service(HOME, |req| {
    let speed = Speed::decode(req).map_err(|_| Failure::BadRequest)?;
    home_all_joints(speed).map_err(|e| Failure::Failed(e.to_string()))?;
    Ok(Vec::new()) // an empty reply
})?;

let reply = client.call(HOME, &encoded_speed, timeout)?;
```

An **action** is a task that takes a while: a goal starts it, it publishes feedback on a topic as it goes,
and it ends with a result. The caller can ask it to stop.

```rust
node.serve_action(MOVE, |goal| reachable(goal), |goal, task| {
    for step in plan(goal) {
        if task.is_canceled() {
            return Ok(position());
        }
        move_to(step);
        task.feedback(&position())?;
    }
    Ok(position())
})?;

client.subscribe(MOVE_FEEDBACK, &Delivery::default(), timeout)?;
let id = client.send_goal(MOVE, &goal, timeout)?.expect("refused");
// … feedback values come with `recv`; `action_feedback` splits off the action ID.
let outcome = client.action_result(MOVE, id, Duration::from_secs(60))?;
```

The node keeps the outcomes of its last 64 finished actions, so the result can be asked for after the
action ended. Tokens on calls (#46) aren't checked yet.

## Site time

Values carry the time they were sampled, and the parts of a robot need to agree on it. A site's record
names one **time source**: a graph node whose catalog has a `kin/time` service
(`kin_net::graph::time` has its name, types and schema). Every other node keeps its own estimate of that
clock; nobody's system clock is changed.

```rust
// On the time source (with `kin/time` in its catalog):
source.serve_time(Duration::ZERO)?;

// On every other node: estimate, keep it within 1 ms, and stamp values with it.
let clock = SiteClock::sync(&ep, &time_source, Duration::from_millis(1), timeout)?;
node.set_clock(Some(clock.clone()));
let t = clock.now();          // site time, nanoseconds since 1970
let e = clock.error();        // how far off it may be now
```

A node makes 8 calls and keeps the one with the shortest round trip. Its error is half that round trip
plus the source's own, and grows by 100 ppm until the next estimate, which comes before the error passes
the budget. The estimate is measured on a monotonic clock, so a change to the system clock doesn't move it.

Measured with the `graph_time` example (50 estimates each):

| Source | Error bound | Real error |
|---|---|---|
| Same machine | 35–52 µs | 12–24 µs |
| Another machine on the LAN | 73–99 µs | not measurable (the two clocks differ); the offset varied by 24 µs |

## A robot as a site

A robot is usually several graph nodes: a main computer, boards for the joints, a camera. A
[site](names-and-apps.md#site-records) groups them under one key. The site record lists each graph node
with the part it plays, the site's time source, and the hash of its type bundle:

```text
# robot.spec, for kin site sign
name Arm 1
graph 0123456789abcdef0123456789abcdef role=main
graph fedcba9876543210fedcba9876543210 role=joint3
time 0123456789abcdef0123456789abcdef
types 69ec276cf5752fba3b8b4b742a62b71f
```

```sh
kin site sign robot.spec --key robot.key --out robot.rec
kin site show robot.rec
```

A tool given the robot's name resolves it to this record, then to each node's catalog. The robot can
move to another network, or replace a board, without the tool needing to know where its nodes are.

The robot's internal links (CAN, RS-485, serial) are best set up as an [area](areas-and-scale.md) whose
boundary is the main computer. Announces from the joint boards then stay inside the robot.

## Microcontrollers

`kin_net::graph::mcu::McuGraph` is a graph node for firmware: no heap, fixed tables sized at compile time,
and a catalog built into the image. The firmware passes it every event of its node, calls `publish` with
each new value, and answers service calls from a function. A board's topics then look the same to
`GraphClient`, `kin topic` and other nodes as any PC's. It doesn't do sealed topics, history or actions
yet; [graph.md §15](../spec/graph.md#15-microcontrollers) lists what it supports and what it costs.

The ESP32-C6 firmware runs one, with the chip's temperature as a topic and its clock as `kin/time`. Over
the board's USB serial link, at 20 values a second, values arrive about 1.1–1.3 ms (median) after the
board stamps them. That's measured against the board's own clock with `SiteClock`, whose error bound was
1.7–2 ms in those runs, so the figure is approximate.

## Not implemented yet

Capability tokens on subscriptions and calls (#46), the local path on systems other than Linux, and coarse
site time for microcontrollers without a clock (from the home node's signed announces, #46). The command-line
tools are in [the graph from the command line](../getting-started/graph-cli.md).
