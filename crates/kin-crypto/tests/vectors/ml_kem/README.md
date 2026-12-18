# ML-KEM-768 (FIPS 203) test vectors

NIST ACVP-Server official FIPS 203 test vectors, fetched 2026-12-07 from
<https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files>, filtered to the
`ML-KEM-768` parameter-set test groups:

- `keygen_768_prompt.json` / `keygen_768_expected.json`: from `ML-KEM-keyGen-FIPS203/`
  (25 AFT keyGen cases; original `prompt.json` sha256 `41fba17a98bd1f1964b0aadc5ea0c719a25c2a147a953a8671e55a5008363fec`,
  `expectedResults.json` sha256 `f88e02c023e01202529f4701fcfd81426ba6a074c0d2a64df044fbadf01e170f`).
- `encap_decap_768_prompt.json` / `encap_decap_768_expected.json`: from `ML-KEM-encapDecap-FIPS203/`
  (25 encapsulation, 10 decapsulation including implicit-rejection cases, 10 encapsulationKeyCheck,
  and 10 decapsulationKeyCheck cases; original `prompt.json` sha256 `ace9bd00814c71c9b1043438533c28c81f57b880d795ff1ab0d0b5a5edc2f29d`,
  `expectedResults.json` sha256 `47709884b4d8b462f5fa7de8b5f88a06b9a774e223c55f32c004351c65fcf122`).
