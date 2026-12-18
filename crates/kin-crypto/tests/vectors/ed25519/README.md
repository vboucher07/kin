# Ed25519 test vectors

Fetched 2026-11-11, vendored verbatim:

| File | Source | Used by |
|---|---|---|
| `rfc8032.txt` | https://www.rfc-editor.org/rfc/rfc8032.txt (sha256 `ed63657ff389301282b169b0abde9b5dd2c7e4d524fdfa5da6ff3094fc93c4c3`) | §7.1 test blocks, parsed directly from the text by `tests/ed25519.rs` (5 cases) |
| `ed25519_test.json` | https://raw.githubusercontent.com/C2SP/wycheproof/main/testvectors_v1/ed25519_test.json (sha256 `ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3`), Apache-2.0 data | `tests/ed25519.rs` (210 cases) |
