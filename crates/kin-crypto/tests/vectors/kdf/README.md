# HMAC-BLAKE2s / Noise HKDF test vectors

No official HMAC-BLAKE2s or Noise-HKDF vectors exist, so these were generated with an independent implementation:
CPython's `hmac` (RFC 2104) over `hashlib.blake2s` (BLOCKLEN 64, HASHLEN 32), by `gen.py` in this directory
(Python 3.14.8, run as `python3 -I gen.py`).

| File | Content |
|---|---|
| `hmac-blake2s.txt` | 132 HMACs: key lengths 0–200 (both sides of the 64-byte block, so long keys are hashed first) × data lengths 0–300 |
| `hkdf-blake2s.txt` | 28 Noise `HKDF(ck, ikm, 3)` results (Noise Protocol Framework rev 34 §4.3), ikm lengths 0–100; `out1`/`out2` are also `HKDF(…, 2)` |

`tests/kdf.rs` additionally checks HMAC against a from-definition rebuild on top of `Blake2s`, and the HKDF against
the Noise construction written out step by step. Full-handshake Noise vectors (cacophony/snow) come with the handshake
step of the build plan.
