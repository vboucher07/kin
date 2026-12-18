# SHA-256 (FIPS 180-4) test vectors

NIST ACVP-Server official `SHA2-256-1.0` test vectors, fetched 2026-12-07 from
<https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files/SHA2-256-1.0>:

- `sha256.json`: 33 byte-aligned AFT cases (spanning empty input through multi-block inputs)
  and 1 Monte Carlo test (MCT, 100 checkpoints × 1 000 iterations) extracted from:
  - `prompt.json` (sha256 `9c4ec74e526cced84cd6dfdf130f2908e2d340b45ea5d9ea0a4019987ee49dac`)
  - `expectedResults.json` (sha256 `776688ef7b6e4dd18ce203ee7d9ee45c6c597248f6c00ec70bdbd59176109e05`)
