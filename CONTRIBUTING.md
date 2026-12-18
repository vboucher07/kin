# Contributing

Kin tracks every change through GitHub issues and pull requests, so each change has a record of why it was
made, what was discussed and how it was tested.

Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md).

## Workflow

1. **Open an issue first.** Every change starts as an issue: a bug report, a feature request or a task
   (documentation, refactoring, tests, CI). Use the templates. Search the existing issues before opening a new
   one. Security vulnerabilities are the exception: report them privately (see [SECURITY.md](SECURITY.md)).
2. **Wait for agreement on larger changes.** A wire format or handshake change, a new protocol feature, a new
   dependency or a large refactor needs the approach agreed in the issue before you start. Small fixes and
   documentation can go straight to a pull request.
3. **Work on a branch** in your fork, named after the issue, e.g. `123-ble-reconnect`.
4. **Open a pull request linked to its issues.** The description must contain `Closes #N` (the PR finishes
   the issue) or `Refs #N` (it is part of it), for every issue it touches. CI fails without one; Dependabot's
   dependency updates are the only exception. Keep each pull request to one change.
5. **Pass CI and review.** `main` is protected: a pull request merges only when CI passes and a maintainer has
   approved it. Pull requests are squash-merged, so the PR title becomes the commit message on `main`.

### Titles

Pull request titles are imperative and say what changes: `Fix stream reset after path repair`, not
`Fixed bug` or `Updates`. Prefix the area when it helps: `kin-net: …`, `kin-cli: …`, `docs: …`, `ci: …`.

### Changelog

A pull request that changes behavior, the wire format, a public API, a CLI command or a config directive adds
an entry under `## [Unreleased]` in [CHANGELOG.md](CHANGELOG.md), in the matching group (Added, Changed,
Fixed, Removed, Security), with the issue number: `- Fix stream reset after path repair (#123).` Changes to
documentation, CI or tests alone need no entry.

### Labels

Issues are labeled by type (`bug`, `enhancement`, `task`), by area (`area: protocol`, `area: crypto`,
`area: routing`, `area: apps`, `area: cli`, `area: firmware`, `area: docs`, `area: ci`) and, where it applies,
`breaking` (a change that needs a new minor version in 0.x, a new major version from 1.0) and
`good first issue`.

## Versioning

Kin follows [Semantic Versioning 2.0.0](https://semver.org/). All published crates share the workspace
version.

A **breaking change** is one to the wire format or handshake (old and new nodes no longer interoperate), a
public Rust API, a CLI command or a config directive.

Kin is in 0.x: releases are real and published, but nothing is promised to stay stable. As Cargo treats 0.x
versions:

- the **minor** version (0.2 to 0.3) goes up for any breaking change;
- the **patch** version (0.2.0 to 0.2.1) goes up for everything else: new features that keep compatibility,
  fixes, performance changes, and raising the minimum Rust version.

1.0.0 will come when the wire format and API are meant to stay stable. From then on, the **major** version
goes up for a breaking change, the **minor** version for compatible features and for raising the minimum
Rust version, and the **patch** version for fixes.

How a release is made is in [RELEASING.md](RELEASING.md).

### What the public API is

Everything public in the published library crates is covered by the versioning rules above, except:

- items marked `#[doc(hidden)]`: internals that other Kin crates, the firmware and the tests need;
- the internal crates `kin-apps` and `kin-web`, published only because `kin-cli` depends on them.

Both can change in any release. Don't use them from outside this repository.

CI runs [`cargo-semver-checks`](https://github.com/obi1kenobi/cargo-semver-checks) on every pull request
against the branch it targets. A pull request that breaks the API on purpose gets the `breaking` label (then
re-run the job, which the label skips) and a line in `CHANGELOG.md`.

## Constraints

- **Rust version.** The published crates build with Rust 1.89 (`rust-version` in `Cargo.toml`; CI checks
  it). Raising it needs an issue (and, from 1.0, a minor version).
- **Dependencies.** `kin-crypto`, `kin-net`, `kin-std`, `kin-web` and `kin-cli` have no dependencies outside
  this workspace; `kin-apps` has three Unicode crates. Do not add others. Tests that need other crates go in
  the separate workspaces under `tools/`.
- **`kin-net` stays `no_std` and free of `unsafe`.** It must build for `thumbv6m-none-eabi` and
  `thumbv7em-none-eabihf` without an allocator. `unsafe` is allowed only in `kin-crypto`'s SIMD backends,
  `kin-std/src/sys/` and `kintv`'s libmpv bindings.
- **Size.** The Cortex-M0+ endpoint build must stay within 128 KiB of flash and 32 KiB of RAM; check with
  `tools/footprint/measure.sh`. The `Node` must stay all-zero when empty so that firmware can keep it in `.bss`.
- **Spec.** A change to the wire format, handshake or routing updates `docs/spec/`, including `vectors.txt`
  and `check.py`.

## Checks

CI runs these on every pull request (`.github/workflows/ci.yml`). Run them locally before pushing:

```sh
cargo fmt --all --check
# also `cargo fmt --check` in fuzz/ and each tools/ workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# the endpoint build (kin-net without `relay`)
cargo test -p kin-net
cargo clippy -p kin-net --all-targets -- -D warnings

# no_std (rustup target add thumbv6m-none-eabi thumbv7em-none-eabihf)
cargo build -p kin-crypto -p kin-net --target thumbv6m-none-eabi
cargo build -p kin-crypto -p kin-net --target thumbv7em-none-eabihf

python3 -I docs/spec/check.py
```

Depending on what you change:

- **A decoder of network input** (`wire/`, `dht/`, area certificates, firmware manifests): run its Kani
  harnesses (`docs/proofs/README.md`). A new decoder needs a harness.
- **`ReplayWindow`, `decode_packet_number` or `SeqWindow`**: run `scripts/lean-proofs.sh` and commit the
  regenerated `docs/proofs/lean/KinNet/Code.lean`.
- **`kin-crypto`**: run `cargo test --release` in `tools/xcheck/`. Code that handles secrets must not branch on
  them, index memory with them or divide by them.
- **The handshake or pairing**: rerun the Tamarin models (`docs/model/run.sh`).
- **Firmware**: each board in `firmware/` is its own workspace; run `cargo build --release` and
  `cargo clippy --release -- -D warnings` in its folder.
- **Performance-sensitive code**: compare before and after with `tools/netcmp/compare.sh`.

## License

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in Kin, as defined
in the Apache-2.0 license, shall be dual licensed under MIT or Apache-2.0, without any additional terms or
conditions.
