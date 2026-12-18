# Run log

Tamarin 1.12.0, Maude 3.5.1, `./run.sh` (one run per lemma, 2 cores, 4 GB heap, 20 min) on a Ryzen 7 5800X3D,
2026-12-11. `flag lemma (kind): result (proof steps) [seconds]`.

## ik_classical.spthy

```
default executable (exists-trace): verified (20 steps)  [64s]
default initiator_key_secrecy_fs (all-traces): verified (177 steps)  [30s]
default responder_key_secrecy_fs (all-traces): verified (287 steps)  [30s]
default initiator_injective_agreement (all-traces): verified (70 steps)  [13s]
default responder_injective_agreement_no_kci (all-traces): verified (198 steps)  [20s]
default initiator_identity_hiding (all-traces): verified (10 steps)  [4s]
default early_data_secrecy (all-traces): verified (44 steps)  [7s]
default early_data_not_forward_secret (exists-trace): verified (13 steps)  [12s]
default early_data_authentic (all-traces): verified (100 steps)  [9s]
default early_data_kci (exists-trace): verified (29 steps)  [68s]
default reroute_key_secrecy_initiator (all-traces): verified (177 steps)  [29s]
default reroute_key_secrecy_responder (all-traces): verified (287 steps)  [34s]
default reroute_authentic (all-traces): verified (49 steps)  [7s]
-D=REROUTE_OLD reroute_key_secrecy_initiator (all-traces): falsified - found trace (16 steps)  [6s]
-D=REROUTE_OLD reroute_authentic (all-traces): falsified - found trace (32 steps)  [22s]
```

## ik_hybrid.spthy

```
-D=PQAUTH kem_secret_to_responder (all-traces): verified (10 steps)  [11s]
-D=PQAUTH kem_secret_to_initiator (all-traces): verified (16 steps)  [16s]
-D=PQAUTH executable (exists-trace): verified (11 steps)  [23s]
-D=PQAUTH initiator_key_secrecy_quantum (all-traces): verified (278 steps)  [82s]
-D=PQAUTH initiator_agreement_quantum (all-traces): verified (30 steps)  [13s]
-D=PQAUTH initiator_identity_hiding_quantum (all-traces): verified (8 steps)  [11s]
-D=PQAUTH responder_key_secrecy_quantum (all-traces): verified (24 steps)  [14s]
-D=PQAUTH responder_agreement_quantum (all-traces): verified (41 steps)  [17s]
default kem_secret_to_responder (all-traces): verified (10 steps)  [9s]
default executable (exists-trace): verified (10 steps)  [12s]
default initiator_key_secrecy_quantum (all-traces): verified (270 steps)  [69s]
default initiator_agreement_quantum (all-traces): verified (26 steps)  [10s]
default initiator_identity_hiding_quantum (all-traces): verified (8 steps)  [9s]
default early_data_secrecy_quantum (all-traces): verified (12 steps)  [10s]
default responder_impersonable_by_quantum (exists-trace): verified (29 steps)  [69s]
```

## pair_cpace.spthy

```
default executable (exists-trace): verified (10 steps)  [1s]
default network_key_secrecy (all-traces): verified (84 steps)  [3s]
default isk_secrecy (all-traces): verified (83 steps)  [3s]
default home_injective_agreement (all-traces): verified (81 steps)  [3s]
default device_agreement (all-traces): verified (48 steps)  [1s]
default network_key_authentic (all-traces): verified (59 steps)  [2s]
default device_identity_authentic (all-traces): verified (86 steps)  [3s]
```

The attacks the lemmas are meant to find (`exists-trace` lemmas named for an attack, and the old re-route key
under `-D=REROUTE_OLD`) show as `verified` (trace found) or `falsified` (all-traces lemma broken), as listed in
README.md.
