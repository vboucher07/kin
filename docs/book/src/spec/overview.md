# Specification and test vectors

The wire protocol is specified in [`docs/spec/`](../../../spec/README.md), separately from this book. The
specification is meant to be enough to write a compatible implementation without reading the Rust code.

| Document | Contents |
|---|---|
| [`README.md`](../../../spec/README.md) | Conventions, byte order, primitives, test-vector inputs, and what is not specified yet |
| [`wire.md`](../../../spec/wire.md) | Varints, the packet type byte, every packet layout, frames, serial framing (COBS + CRC-16) |
| [`handshake.md`](../../../spec/handshake.md) | Noise IK and the hybrid suites (0, 1, 2, 3, 5, 7), key schedule, transcript, transport parameters, early data |
| [`transport.md`](../../../spec/transport.md) | Data packets, packet number compression, the replay window, ACKs, streams, flow control, deadlines |
| [`routing.md`](../../../spec/routing.md) | Addresses, announces, hash-chain tokens, path requests, relay labels, re-routes, areas |
| [`graph.md`](../../../spec/graph.md) | The graph: typed topics, delivery settings, fan-out, shared memory, services, actions, site time, tools, ROS 2 bridge |
| [`capabilities.md`](../../../spec/capabilities.md) | Offline grants: the signed chain, delegation, revocation snapshots |
| [`mailbox.md`](../../../spec/mailbox.md) | Sealed mail stored for offline devices: deposit, quotas, pickup |
| [`names.md`](../../../spec/names.md) | Global names: label rules, grants, zone logs, root lists, resolution, phone numbers, emergency lookup, DNS through `kin tun` |

## Test vectors

`docs/spec/vectors.txt` has 44 values (`name = hex`) produced by the implementation from fixed seeds: an
announce, both handshake messages, the derived keys, data packets, re-route MACs, announce chain steps and
serial frames. `cargo test` fails if the implementation stops matching the file.

`docs/spec/check.py` is a separate implementation in Python, using only the standard library (it includes its
own X25519, Ed25519 and ChaCha20-Poly1305), written from the specification text. It recomputes the classical
vectors:

```sh
python3 -I docs/spec/check.py
```

## Decoding captures

`kin dump` decodes Kin packets from a pcap file: headers, announces with their metrics and chain tokens,
handshake headers, path requests, trace packets and relay labels. Encrypted payloads are shown as lengths.

```sh
tcpdump -i any -w capture.pcap udp port 4243
kin dump capture.pcap
```

Options: `--udp-port P` for another port, `--label-len N` for 1-byte labels, `--hex` to print packet bytes,
`--max N` to stop after N packets.
