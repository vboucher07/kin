# X25519 test vectors

Fetched 2026-11-11, vendored verbatim:

| File | Source | Used by |
|---|---|---|
| `rfc7748.txt` | https://www.rfc-editor.org/rfc/rfc7748.txt (sha256 `279ca0ecc5e92e2962e27b846986aeb74729d9dd34bd4a04a362f80dcb596ad3`) | §5.2 and §6.1 values, copied inline into `tests/x25519.rs` |
| `x25519_test.json` | https://raw.githubusercontent.com/C2SP/wycheproof/main/testvectors_v1/x25519_test.json (sha256 `35c3f5231cf25cc640b524d403461deee9e49441d5d915a3a25b2c8ff5adbe7d`), Apache-2.0 data | `tests/x25519.rs` (518 cases) |

`json.rs` is not a vector file: it is the small dependency-free JSON reader shared by `tests/x25519.rs` and
`tests/ed25519.rs` (included with `#[path]`).
