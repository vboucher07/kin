# `kin-xcheck`: differential tests and fuzz targets

Dev-only cross-checks comparing `kin-crypto` against formally verified (`libcrux` / HACL\*)
and independent reference implementations. Kept in a standalone
workspace outside `the main workspace` so `kin-crypto` keeps zero dependencies.

## Reference implementations

| Primitive in `kin-crypto` | Reference crate | Fuzz target |
|---|---|---|
| `aes_gcm` (portable, AES-NI, VAES) | `aes-gcm` (RustCrypto) | `xcheck_aes_gcm` |
| `sha3` (SHA3-256/512, SHAKE128/256), `sha256`, `sha512` | `libcrux-sha3`, `libcrux-sha2` (HACL\*) | `xcheck_sha3` |
| `ml_kem` (ML-KEM-768 keygen, encaps, decaps, implicit reject, pk check) | `libcrux-ml-kem` | `xcheck_ml_kem` |
| `ml_dsa::{dsa44, dsa65}` (keygen, deterministic & hedged sign, verify) | `libcrux-ml-dsa` | `xcheck_ml_dsa` |
| `lms` (LMS/HSS keygen, sign, verify, malformed inputs) | `hbs-lms` | `xcheck_lms` |

## Running differential tests

From `tools/xcheck/`:

```sh
cargo test --release
```

## Running the differential fuzz targets

Requires a nightly Rust toolchain and `cargo-fuzz`. From `tools/xcheck/`:

```sh
cargo +nightly fuzz run xcheck_aes_gcm -- -max_total_time=600
cargo +nightly fuzz run xcheck_sha3    -- -max_total_time=600
cargo +nightly fuzz run xcheck_ml_kem  -- -max_total_time=600
cargo +nightly fuzz run xcheck_ml_dsa  -- -max_total_time=600
cargo +nightly fuzz run xcheck_lms     -- -max_total_time=600
```
