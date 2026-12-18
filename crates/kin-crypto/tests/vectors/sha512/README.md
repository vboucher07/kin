# SHA-512 test vectors

NIST CAVP "SHA Test Vectors for Hashing Byte-Oriented Messages", fetched 2026-11-11 from
https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/shabytetestvectors.zip
(sha256 of the zip `929ef80b7b3418aca026643f6f248815913b60e01741a44bba9e118067f4c9b8`). Files copied verbatim (except where noted):

| File | Content |
|---|---|
| `SHA512ShortMsg.rsp` | 129 messages, 0–1024 bits |
| `SHA512LongMsg.rsp` | **trimmed** to every 16th record (8 of 128, lengths spread over 1816–102400 bits) to keep the repo small; the other records are byte-identical to NIST's |
| `SHA512Monte.rsp` | Monte Carlo test, 100 checkpoints × 1000 chained hashes (procedure: SHAVS §6.4) |

The FIPS 180-4 examples ("abc", the 896-bit two-block message, one million `a`) are written inline in
`tests/sha512.rs` (https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values).
