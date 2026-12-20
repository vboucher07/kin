# The graph: typed topics for robots and devices

The graph is how programs and boards on a Kin network publish typed data, such as sensor readings, joint
angles or camera frames, and find each other's data. The design is in
[`docs/spec/graph.md`](https://github.com/vboucher07/kin/blob/main/docs/spec/graph.md). This page covers
the parts implemented so far: typed messages, catalogs, and grouping a robot's nodes as a site.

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

## Not implemented yet

Subscribing to topics and receiving values (#131), fan-out to many subscribers (#132), shared memory on
one machine (#133), services and actions (#134), site time (#135), and the `kin graph` and `kin topic`
tools (#136).
