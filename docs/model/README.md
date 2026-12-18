# Tamarin models of the handshake

Symbolic models of the protocol as built, for the [Tamarin prover](https://tamarin-prover.com/). Each speaks of the code's
messages and keys; what each one leaves out is written at its top.

| File | What | Flags |
|---|---|---|
| `ik_classical.spthy` | Noise IK (suites 0 and 2): early data, the replay filter, re-routes (path repair) | `-D=REROUTE_OLD`: the re-route key as it was before (from the public handshake hash) |
| `ik_hybrid.spthy` | The hybrid suites against a quantum attacker (one who can take discrete logs): X25519 + ML-KEM-768, suites 1/3 | `-D=PQAUTH`: suites 5/7, the initiator also authenticated with ML-KEM |
| `pair_cpace.spthy` | Pairing a device with CPace (the code, the network key, the device's identity) | — |
| `announce_chain.spthy` | Post-quantum announces: hash-chain sequence tokens against an attacker who forges Ed25519; results in `log-announce.md` | — |

`run.sh` and the results are in `log.md`.

## Rerun

Needs Tamarin 1.12.0 and Maude 3.5.1 on `PATH`.

```sh
./run.sh ik_classical.spthy                  # every lemma, one Tamarin run each
./run.sh ik_classical.spthy -D=REROUTE_OLD reroute_key_secrecy_initiator
./run.sh ik_hybrid.spthy -D=PQAUTH
TIMEOUT=3600 MEM=6g ./run.sh pair_cpace.spthy device_agreement
```

Each lemma gets at most `TIMEOUT` seconds (default 1800) and `MEM` of heap (default 4g) on 2 cores.
Run one theory at a time: some lemmas take several GB, and three at once ran a 31 GB desktop out of
memory. A result line is `flag lemma (kind): verified|falsified (steps) [seconds]`; `no result` is a
timeout or the heap cap. For a falsified lemma, `tamarin-prover interactive .` shows the attack.

## How to read the lemmas

- The responder accepts any initiator's static key (IK), the attacker's own included. Lemmas about the
  responder therefore speak of sessions whose peer key belongs to an honest identity (`Key(I, S)`).
- `RevealLtk(A)` is the theft of A's seed; `Quantum()` is the attacker using a quantum computer once
  (it then learns the discrete log of any public key it saw).
- Lemmas marked `[reuse]` are helpers that later proofs build on.
