# Fuzzing

`cargo-fuzz` (libFuzzer) targets for every parser that reads untrusted bytes. This crate is outside the workspace, so normal
builds and tests don't need nightly; `libfuzzer-sys` is a dev-only dependency that never reaches the core.

The stress test `s1_fuzz_live_pair` (`crates/kin-net/tests/stress_node.rs`) already throws random
mutations of real packets at a live pair on stable Rust. These targets add coverage guidance, so the fuzzer
learns which inputs reach new code, and they reach the frame and transport layers directly.

| Target | What it feeds | Who controls those bytes |
|---|---|---|
| `packet` | Every packet parser (type byte, data, handshake init/response, path request/refused, trace request/reply, announce (local and global) + signature check, `kin.area` certificates and app data, transport params, control packets, discovery beacons, varints) at link ID lengths 0–9 | Anyone on the link |
| `frames` | The frame decoder, every frame and every ACK range | An authenticated peer |
| `transport` | A stream transport (MCU fixed buffers or PC `Vec`s) driven by a script of received payloads, time passing and local app calls | An authenticated peer |
| `node` | A whole relay-build node (a boundary, with a backbone interface) with an honest peer: raw packets from anyone, the peer's real packets corrupted in flight, and real traffic so sessions exist | Anyone on the link |
| `pair` | The pairing state machines (new device and home node) with packets from anyone, plus a home node with the wrong code relayed to the device: it must never pair | Anyone on the LAN |
| `config` | The daemon's interface config file | The local admin |
| `dht` | The type-5 envelope and every DHT RPC (re-encoded to the same bytes), the locator parser and checks, and a live DHT node with a lookup in flight | Anyone on the backbone |
| `capability` | Offline token framing, resource syntax and byte-for-byte round trip | Peers presenting tokens |
| `mailbox` | Sealed values, deposits, pickup and acknowledgment framing | Mailbox clients and homes |
| `graph` | Graph type schemas, values (decoded by schema and by the codec generated code uses; a decoded value re-encodes stably), catalogs (a rewrite of a parsed catalog parses to the same entries), control-stream messages, announce app data and topic patterns | Any graph node (catalogs, control messages), any publisher (values), any subscriber (patterns) |
| `names` | Global names: grants, proven grants, recovery requests and cancels, tree heads, root lists (each also framed to reach the body parser), labels and punycode (normal forms must be stable), typed input, dialled numbers, and the DNS questions `kin tun` answers | Any zone, anyone on the network (grants), any app (DNS on the TUN) |

Checks beyond "never panics": decoded varints re-encode to the same bytes; every frame consumes at least one
byte; an ACK frame yields at most its advertised number of ranges.

## Running

With a nightly toolchain and `cargo install cargo-fuzz`, from the repository root:

```sh
cargo +nightly fuzz run packet                                      # until a crash or Ctrl-C
cargo +nightly fuzz run node fuzz/corpus/node fuzz/seeds/node -- -max_total_time=900
```

`fuzz/seeds/node/handshake` gets the honest peer's session up and a stream open (no corruption), so the
fuzzer starts from a live session. Corpora (`fuzz/corpus/`) and crashes (`fuzz/artifacts/`) aren't
committed. A crash found here becomes a regular unit test next to the code it breaks, then gets fixed.
