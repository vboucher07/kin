# SHA-3 and SHAKE (FIPS 202) test vectors

NIST ACVP-Server official FIPS 202 test vectors, fetched 2026-12-07 from
<https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files>, filtered to
byte-aligned AFT cases with message length ≤ 4096 bytes and paired with their expected digests:

| File | Source | Count |
|---|---|---:|
| `sha3_256.json` | `SHA3-256-2.0/` | 146 |
| `sha3_512.json` | `SHA3-512-2.0/` | 79 |
| `shake128.json` | `SHAKE-128-FIPS202/` | 225 |
| `shake256.json` | `SHAKE-256-FIPS202/` | 30 |
