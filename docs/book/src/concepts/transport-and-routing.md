# Transport, relays and routing

## Inside a session

A session carries frames similar to QUIC's:

- **Streams**: reliable, ordered byte streams with flow control. A session can have many, and a lost packet on
  one stream does not block the others.
- **Datagrams**: unreliable messages. `kin tun` sends IPv6 packets as datagrams, so TCP inside the tunnel does
  not run over a second reliable layer. Each carries a sequence number, and the receiving side puts packets
  back in order before they reach the TUN device, briefly holding those that arrive early. The packets'
  source and destination addresses aren't sent: the session already identifies both ends.
- **Messages with a deadline and an urgency** (0 to 7). If a message cannot be delivered before its deadline,
  it is dropped rather than retransmitted, and more urgent messages are sent before bulk data on the same
  session. `kin pipe` uses this for live video, for example with a 200 ms deadline for ordinary frames and
  600 ms for keyframes.

Congestion control is BBR with paced sending. On slow links it switches to NewReno. Both are tuned to tolerate
random loss and reordering: on a 100 Mbit/s path with 40 ms RTT and 5 % random loss, one transfer reaches
8.7 MB/s, where Linux TCP with CUBIC reaches 0.18 MB/s (see [Comparison](../comparison.md)).

Early data (0-RTT) is described in [Identities and cryptography](identities-and-crypto.md#early-data). Between two
PCs that have never talked, the initiator first fetches the destination's ML-KEM key, so a request and its reply
on a 40 ms path take 122 ms (three round trips) with the default post-quantum settings.

## Announces

A destination becomes reachable by sending an announce: its public key, name hash, a sequence number, optional
app data, and an Ed25519 signature. With no app data, an announce is 117 bytes for a version-1 destination and
182 bytes for a version-2 one (post-quantum ID and hash-chain token included). Both fit in one LoRa frame.

Nodes rebroadcast announces that change their path table. On a shared medium (a radio channel or a broadcast
LAN), a node drops its pending rebroadcast if it hears a neighbor send the same announce at the same or lower
cost. Each node adds three unsigned fields as it passes an announce on:

- the hop count;
- the total cost, from each link's rate or its `cost=` setting;
- the lowest link rate on the path.

Each node keeps a path for every destination it has heard. An announce with a newer sequence number replaces
the stored path. For the same sequence number, a path with lower cost replaces it, so a route over fast links
wins over a shorter one over slow links. A second next hop for the same destination is kept as an alternate,
which multipath uses.

An application can ask for a minimum path rate when it connects, such as 8 Mbit/s for a video stream. A relay
whose onward path is slower refuses the handshake right away.

Interfaces slower than 10 Mbit/s keep a share of their capacity for the node's own traffic. By default relayed
sessions get 10 % of such a link; `relay-share=` and `relay-policy=cap|share|own-first` change this.

## Relaying by label

When a handshake passes through relays, each relay assigns the session a label for each direction: 4 bytes, or
1 byte toward a small microcontroller endpoint.

```text
A --[7a21]--> relay 1 --[03c9]--> relay 2 --[51e0]--> B
```

For each later data packet, a relay looks up (incoming interface, previous hop, label), replaces the label, and
sends the packet on. Relays keep two small table entries per session. They have no session keys and cannot read
or modify the payload without detection.

## Path changes

**Address changes.** If an endpoint's IP address changes, for example when a laptop moves from Wi-Fi to a phone
tether, its packets from the new address still authenticate under the session keys. The other side validates
the new address and starts sending there. Streams are not interrupted.

**Failed relays.** An endpoint notices a dead path after about 2 seconds without acknowledgments, or right away
when a TCP or BLE link closes or a liveness probe fails. It then sends a re-route message over another path. The
message is authenticated with a key derived from the handshake's chaining key, so an observer cannot forge one.
The session continues on the new path with the same keys. In a test with a live 720p video stream, the stall
when the middle relay was killed was under one second.

**NAT traversal.** When two endpoints behind NAT reach each other through a relay, they try to open a direct UDP
path (hole punching), coordinated with a token derived from the session. If it works, the session moves to the
direct path. Behind symmetric NAT it stays on the relay.

## Multipath

When there are two direct interfaces to the peer (for example Ethernet and Wi-Fi) or two relayed routes that do
not share a relay, a session can send on both. Each path has its own congestion control, RTT estimate and loss
detection. Bulk data is split in proportion to each path's delivery rate; urgent messages go on the path with
the lowest RTT. Over two 100 Mbit/s links, one transfer reaches 23.4 MB/s (187 Mbit/s).

## Lossy and slow links

**Per-hop retransmission.** End-to-end loss grows with the number of hops: three radio hops with 10 % loss each
lose 27 % of packets end to end. With `arq=on` on an interface, each hop acknowledges and resends its own frames.
The handshake records that the path has per-hop recovery, and the endpoints lengthen their loss timers so they
do not retransmit what a hop is already resending. In a simulation of three 10 %-loss hops, throughput went from
0.18 to 0.78 of a single hop's capacity.

**Slow links.** Handshake timeouts, congestion windows, keepalives and liveness probes are derived from the link
rate. Kin works down to 40 bit/s; at that rate an idle link carries about 0.14 bit/s of probes.
