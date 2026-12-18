# AES-256-GCM test vectors

- `aes_gcm_test.json`: Project Wycheproof, unmodified, from
  <https://raw.githubusercontent.com/C2SP/wycheproof/main/testvectors_v1/aes_gcm_test.json>
  (fetched 2026-12-06). Apache-2.0 test data. Parsed by a small JSON reader inside
  `tests/aes_gcm.rs`.
- `gcmEncryptExtIV256.rsp` and `gcmDecrypt256.rsp`: NIST CAVP GCM test vectors, fetched 2026-12-06
  from
  <https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/mac/gcmtestvectors.zip>
  (sha256 of the zip `f9fc479e134cde2980b3bb7cddbcb567b2cd96fd753835243ed067699f26a023`), filtered
  to the `Keylen = 256`, `IVlen = 96`, `Taglen = 128` sections (375 encrypt and 375 decrypt cases,
  verbatim from NIST's files).
- McGrew & Viega "The Galois/Counter Mode of Operation (GCM)" Appendix B Test Cases 13–16 (the
  256-bit key, 96-bit IV cases) are written inline in `tests/aes_gcm.rs`.
