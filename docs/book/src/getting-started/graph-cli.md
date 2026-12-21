# The graph from the command line

The `kin` binary can look at and use any graph node ([the graph](../concepts/graph.md)) without
code: everything a node offers is described by its catalog, and values are decoded with the schemas
in it. A topic, service or action is named `NODE/NAME`, where `NODE` is the node's `kin.graph`
address.

## What's there

```sh
kin graph                    # every graph node heard in 3 s (--duration SECS)
kin graph 6f0d…e2            # one node
kin graph --site site.rec    # the nodes a site record lists (a file, or a site ID from the DHT)
```

```text
6f0d4c8a19be27a1c05d3e7f9a4b12e2 (arm)  catalog 3a91c2f0
  topic   arm/state                test.State           every value, history 4
  topic   arm/count/feedback       test.Sum
  service arm/add                  test.Add -> test.Sum
  action  arm/count                test.Count -> test.Sum (feedback topic 1)
```

Types are named from the catalog's schemas. A node may leave its schemas out of its catalog; give
them with `--types FILE` (any graph command, repeatable). Without a schema, values print as hex.

## Topics

```sh
kin topic echo NODE/arm/state                 # every value: sequence number, stamp (s), value
kin topic echo NODE/arm/state --latest --limit 10
kin topic hz NODE/arm/state                   # rate, and the shortest and longest gap, each second
kin topic bw NODE/arm/state                   # bytes per second
```

```text
1204 1766000000.123456789 {x: 1.5, n: 1204}
```

`--history N` asks for stored values first, `--hex` prints the bytes.

With `--watch`, `topic echo` serves the latest 20 values as a `kin.web` live page instead of printing
them. It prints the page's address; `kin fetch --watch kin://ADDRESS/` (or Retty) shows it. As for
`kin web dashboard`, only the keys in `~/.config/kin/web_allow` (or `--allow-file`) may read it,
or anyone with `--open`.

## Values as text

Values are written the way they print: `{field: value, ...}`, lists in `[...]`, strings in double
quotes, bytes as `0x` and hex, times in nanoseconds (an `ns` suffix is allowed). Fields may come in any
order, and omitted fields are zero, so `{n: 7}` is a whole `test.State`. The value is checked against
its type (ranges, bounds) before anything is sent.

## Publishing

`kin topic pub` publishes as a graph node of its own, with one topic:

```sh
kin topic pub cli/state test.State '{x: -1.25, n: 7}' --types test.kin               # once
kin topic pub cli/state test.State '{x: 0, n: 1}' --types test.kin --rate 10 --limit 100
```

It prints its address (`publishing ADDRESS/cli/state`). Published once, it keeps the value in its
history (1 by default, `--history N`) and stays up, so later subscribers get it. `--latest` offers
the topic as "latest value only".

## Services and actions

```sh
kin call NODE/arm/add '{a: 2, b: 40}'
{s: 42}

kin action send NODE/arm/count '{to: 3}'
goal accepted: action 1
feedback: {s: 1}
feedback: {s: 2}
feedback: {s: 3}
succeeded: {s: 3}
```

`--cancel-after SECS` cancels the action after that long and prints how it ended.

## Recording and playing back

```sh
kin bag record NODE/arm/* OTHER/camera/info --out run.bag --duration 60
kin bag info run.bag
kin bag play run.bag --speed 2 --loop
```

`bag record` subscribes to every topic matching each pattern (`*` is one name segment, `**` any
number) with "every value", and writes the values with their stamps and sequence numbers, and each
node's catalog. It flushes every second, so a recording stopped hard loses at most the last second.

`bag play` is a graph node with one topic per recorded topic, under the same name and type, and
publishes the values at their recorded pace (`--speed X`), with their recorded stamps (`--restamp`
uses the current time). It starts after `--delay SECS` (2 by default), to give subscribers time to
find it. When two recorded nodes have a topic of the same name, play one at a time with
`--node NODE`.

The bag format is simple: `KINBAG1\n`, then records `kind u8 | length u32 | body`, where kind 1 is a
node's catalog (`node[16] | catalog`) and kind 2 a value (`node[16] | topic_id u64 | seq u64 |
stamp i64 | data`), little-endian.
