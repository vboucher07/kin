# LMS / HSS (RFC 8554, NIST SP 800-208) test vectors

Official test vectors fetched 2026-12-07:

- `rfc8554_appendix_f.json`: Test Case 1 (`L=2`, `H5/W8` + `H5/W8`) and Test Case 2 (`L=2`,
  `H10/W4` + `H5/W8`, including Appendix A private seeds and `I` values), extracted verbatim
  from <https://www.rfc-editor.org/rfc/rfc8554.txt>
  (sha256 `d5bfdbd457dfe7bc5f67cc1f62482999c2f55bf8033f2af56da323f2ffc2c055`).
- `acvp_lms_keygen_prompt.json` / `acvp_lms_keygen_expected.json`: verbatim from NIST
  ACVP-Server `gen-val/json-files/LMS-keyGen-1.0/` (9 AFT keyGen cases across
  `LMS_SHA256_M24_H5`/`LMOTS_SHA256_N24_W2` and `LMS_SHA256_M24_H10`/`LMOTS_SHA256_N24_W1`):
  - `prompt.json` sha256 `0573a969d942cbe229731cee4904dacffa27314632f87ed04afd35f10ae042ce`
  - `expectedResults.json` sha256 `fda6cbdc498bda9af70b73ab27be42136b9ddbfcbc76e9792576df78b88cfb7e`
- `acvp_lms_sigver_sp800_208_prompt.json` / `acvp_lms_sigver_sp800_208_expected.json`:
  verbatim from NIST ACVP-Server `gen-val/json-files/LMS-sigVer-SP800-208/` (8 sigVer cases):
  - `prompt.json` sha256 `eaa38d203490458871dac8dfc31cf9f2b8938a22654681261ea6783abc9704ff`
  - `expectedResults.json` sha256 `3bff3e961e8e9bbdeca8d4e2428ac2fd162f95d3b5f76837a761b7b4424bbb7a`
- `acvp_lms_sigver_1_0_prompt.json` / `acvp_lms_sigver_1_0_expected.json`: verbatim from NIST
  ACVP-Server `gen-val/json-files/LMS-sigVer-1.0/` (8 sigVer cases):
  - `prompt.json` sha256 `5a99355c7524c08a6116be6583eb00e2cc12f903d1a810613c736900a56eb43d`
  - `expectedResults.json` sha256 `de2887c62dfa4bb9c4d706306e72dbf4794a5dd14e3388f32605f5f1c6cd4df1`
