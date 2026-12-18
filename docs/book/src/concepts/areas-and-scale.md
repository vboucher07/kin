# Areas, the DHT and larger networks

In a small network every node hears every announce. That stops working at a few thousand nodes: in simulation, a
flat network of 5 000 nodes fills its path tables and starts evicting routes that are in use. Kin adds two
optional layers for larger networks. A network that configures neither behaves exactly as before.

## Areas

An area is a set of interfaces marked `area=<name>` in the config. Links between areas are marked
`area=backbone`.

- Ordinary announces stay inside their area. A small area behind a slow link does not receive the rest of the
  network's announces.
- A *boundary* is a node that holds a certificate signed by the area's key (`area-cert`). Boundaries connect
  the area to the backbone. On the backbone, only one announce per area is flooded, not one per destination.
- Boundaries run a Kademlia DHT over Kin. A destination marked global (`global <service>` in the config, or
  `--global` on the command line) is published in the DHT as a signed locator record: its address and the
  areas it can be reached in.
- To reach a destination in another area, a node's boundary looks up the locator, then forwards the handshake
  over the backbone to a boundary of the target area. Relays along the way assign labels as usual, so data
  packets are label-switched end to end.

Results from the simulator, 5 000 nodes in 100 areas with 2 boundaries each:

| Measure | Result |
|---|---|
| Announce bytes received per non-boundary node | 112 times less than the flat network |
| Connects to destinations in other areas | 100 of 100 |
| Same, with 20 % of DHT nodes dropping or misrouting requests | 100 of 100 |
| Same, with 10 % of DHT nodes leaving per hour | 99 of 100 |
| Sessions through a boundary that dies | 20 of 20 moved to the other boundary |

The same mechanism has also run on real machines, as a two-area deployment over three hosts.

## Location numbers and signed paths

Flooding one announce per area works up to thousands of areas. Beyond that, Kin can aggregate routes the way IP
does with prefixes, while keeping addresses tied to keys. These features have only been tested in the
simulator.

### Location numbers

An area can receive a *location grant* from a parent, a 108-byte signed record with a three-level number
`region.provider.area`, each part from 1 to 65 535. The number fits in the existing 8-byte area ID field, so the
wire format does not change.

- Top-level relays route on the region only.
- Regional relays route on `region.provider`.
- Provider relays route on the full number.

Lookups use longest-prefix match. The DHT still maps a destination's address to its current location, so a
destination's address does not change when its location does.

### Signed path segments

On the IP internet, a network can announce routes it does not own (a BGP hijack). Kin uses signed path
segments, similar in design to SCION:

- An area owner signs each transit hop it offers. A hop includes a transit policy (any traffic, same region
  only, customers only, or no transit), a cost and an expiry. Hops are chained by hash, so they cannot be
  removed, reordered or combined with other segments.
- A sender picks a segment that allows its traffic and sends its handshake along it.
- Each border on the way checks the signatures and both the signed and its own local policy before it assigns
  labels. Data packets after the handshake carry no extra bytes.

Results from the simulator, 100 000 areas (20 regions × 50 providers × 100 areas), with forged and
out-of-policy segments offered at every boundary:

| Measure | Result |
|---|---|
| Largest routing table on a top-level relay | 139 entries |
| Largest routing table on a regional or provider relay | 339 entries |
| Forged or out-of-policy segments used | 0 of 800 |
| Connects between areas | 100 of 100, p50 425 ms, p95 570 ms |
