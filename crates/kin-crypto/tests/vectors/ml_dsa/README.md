# ML-DSA-44 and ML-DSA-65 (FIPS 204) test vectors

NIST ACVP-Server official FIPS 204 test vectors, fetched 2026-12-07 from
<https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files>, filtered to the
`ML-DSA-44` and `ML-DSA-65` parameter-set test groups (`external`, `pure` for sigGen/sigVer):

- `keygen_44_65_prompt.json` / `keygen_44_65_expected.json`: from `ML-DSA-keyGen-FIPS204/`
  (50 AFT keyGen cases: 25 ML-DSA-44 + 25 ML-DSA-65; original `prompt.json` sha256
  `e452891e6849605ece0dedaf0d4cd216cda283abd950d7503921e7b46a3f7953`, `expectedResults.json`
  sha256 `2de20e48f07d0e3895b84197917f564504670f17c368a36eae1eed4bc20dbf85`).
- `siggen_44_65_prompt.json` / `siggen_44_65_expected.json`: from `ML-DSA-sigGen-FIPS204/`
  (60 AFT pure external sigGen cases: 15 deterministic + 15 hedged each for ML-DSA-44 and
  ML-DSA-65; original `prompt.json` sha256
  `ac916a58f4db15d30684686deaec4426b8d713932f0389ff2728e93abd7f62d6`, `expectedResults.json`
  sha256 `17bf0355c6e30c58bf2947d01c1018c0290cb675faf1801a480ab2887e435261`).
- `sigver_44_65_prompt.json` / `sigver_44_65_expected.json`: from `ML-DSA-sigVer-FIPS204/`
  (30 AFT pure external sigVer cases: 15 ML-DSA-44 + 15 ML-DSA-65 including valid and invalid
  signatures; original `prompt.json` sha256
  `c079f98addbde09bb8a577fa37683fa592a32e82ea116f1de21c91eda8c8c9bb`, `expectedResults.json`
  sha256 `09404115e6ae01df4d7da39d26923f5e7d0f4f4aa8337968e06151ec322e4013`).
