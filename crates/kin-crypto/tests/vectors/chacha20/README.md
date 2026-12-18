# RFC 8439 test vectors (ChaCha20, Poly1305, AEAD)

- `rfc8439.txt`: RFC 8439 "ChaCha20 and Poly1305 for IETF Protocols", unmodified, from
  <https://www.rfc-editor.org/rfc/rfc8439.txt> (fetched 2026-11-11).
- `rfc8439.rs`: test helper that reads the hex dumps straight out of the RFC text, so the tests
  compare against the RFC's own bytes instead of a hand transcription. Included by
  `tests/chacha20.rs`, `tests/poly1305.rs` and `tests/aead.rs` with `#[path]`.

Used sections: §2.3.2, §2.4.2, §2.5.2, §2.6.2, §2.8.2 and Appendix A.1–A.5. The quarter-round
vectors (§2.1.1, §2.2.1) are unit tests inside `src/chacha20.rs`, because the quarter round is
not public.
