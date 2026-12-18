# ChaCha20-Poly1305 AEAD vectors

- `chacha20_poly1305_test.json`: Project Wycheproof, unmodified, from
  <https://raw.githubusercontent.com/C2SP/wycheproof/main/testvectors_v1/chacha20_poly1305_test.json>
  (fetched 2026-11-11). Apache-2.0 test data. Parsed by a small JSON reader inside `tests/aead.rs`.
- The RFC 8439 §2.8.2 and Appendix A.5 vectors are read from `../chacha20/rfc8439.txt`.
