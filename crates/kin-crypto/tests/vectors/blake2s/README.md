# BLAKE2s test vectors

Official known-answer tests from the BLAKE2 reference repository (CC0 / Apache-2.0 data), fetched 2026-11-11:

| File | Source | Content |
|---|---|---|
| `blake2s-kat.txt` | https://raw.githubusercontent.com/BLAKE2/BLAKE2/master/testvectors/blake2s-kat.txt (verbatim, sha256 `a915b96fc07f6ece3b3355a5cbb813dbf9cd0ad37c22a9b89bf11f9c47922418`) | 256 keyed vectors, key `00..1f`, inputs `00..` of length 0–255 |
| `blake2s-kat.json` | https://raw.githubusercontent.com/BLAKE2/BLAKE2/master/testvectors/blake2-kat.json (sha256 `5031ac14800798ae15cee79c04d65e326a575f2c968c7e2846a79bd07a1c0e61`), filtered to the BLAKE2s entries with `jq '[.[]\|select(.hash=="blake2s")]'` | 256 unkeyed + 256 keyed vectors |

The RFC 7693 Appendix B ("abc") and Appendix E self-test (grand hash `6a411f08…`) values are written inline in
`tests/blake2s.rs`, from https://www.rfc-editor.org/rfc/rfc7693.txt.
