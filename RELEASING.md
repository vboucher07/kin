# Releasing

Releases follow [Semantic Versioning](https://semver.org/); [CONTRIBUTING.md](CONTRIBUTING.md#versioning)
says which part of the version a change bumps. All published crates (`kin-crypto`, `kin-net`, `kin-std`,
`kin-apps`, `kin-web`, `kin-cli`) are released together at the workspace version.

From 1.0.0, a release with a breaking change to a frozen part is a major release. A breaking change to a part
the specification lists as experimental ([§3](docs/spec/README.md#3-stability)) goes in a minor release, and
its `CHANGELOG.md` entry says which part changed.

## Making a release

From an up-to-date clone, logged in to `gh` with an account that may push release tags:

```sh
scripts/release.sh minor            # or major, patch, or an exact version: 0.2.0, 0.3.0-rc.1
```

It shows the version change and the release notes (the `[Unreleased]` section of `CHANGELOG.md`) and asks
before doing anything. Then it carries out the steps below on its own: it opens the release issue and pull
request, waits for CI and the merge, tags the merge commit, and follows the release workflow until the
crates are published. `--dry-run` shows the changes without creating anything. If it is interrupted, run it
again with the same version: it picks up the open pull request, or only tags if the release commit is
already on `main`. Its commits and the tag use your GitHub `noreply` address.

Write the release notes before running it: everything under `## [Unreleased]` becomes the release's notes.

### Dry-running the release workflow before tagging

Before pushing a release tag, run a manual dry run of `.github/workflows/release.yml` on `main`:

```sh
gh workflow run release.yml --ref main
```

(Or trigger **Actions → Release → Run workflow** on `main` in the GitHub UI.) Manual runs always execute in
dry-run mode: they build every binary and firmware image and upload them as workflow artifacts, and verify
all six crates in dependency order with `cargo publish --dry-run --workspace`, while skipping the tag and
changelog checks, GitHub release creation, and real crates.io publishing. Full CI is skipped by default on
dry runs (since CI already runs on `main`; pass `-f run_ci=true` to include it).

## Steps

These are what `scripts/release.sh` does, for reference or for doing a release by hand.

1. **Open a release issue** ("Release 1.2.0") and collect the pull requests that go in.
2. **Prepare the release in one pull request** linked to that issue:
   - set `version` under `[workspace.package]` in `Cargo.toml`, and the same version for every crate under
     `[workspace.dependencies]`;
   - run `cargo update --workspace` so `Cargo.lock` matches;
   - in `CHANGELOG.md`, rename `## [Unreleased]` to `## [1.2.0] - YYYY-MM-DD`, add an empty
     `## [Unreleased]` above it, and update the links at the bottom: `[Unreleased]` compares
     `v1.2.0...HEAD`, and `[1.2.0]` compares the previous tag with `v1.2.0` (the first release links to its tag);
   - check that `cargo publish --dry-run -p <crate>` passes for each crate, in the order of step 5.
3. **Merge it, then dry-run the release workflow** on `main` (`gh workflow run release.yml --ref main`) and
   confirm every build job and `cargo publish --dry-run` passes before tagging.
4. **Tag the merge commit** on `main`:
   ```sh
   git switch main && git pull
   git tag -a v1.2.0 -m "Kin 1.2.0"
   git push origin v1.2.0
   ```
5. **The tag runs `.github/workflows/release.yml`**, which:
   - checks that the tag matches the workspace version and that `CHANGELOG.md` has a section for it
     (`scripts/changelog-section.sh`);
   - runs the full CI;
   - creates the GitHub release, with the changelog section as its notes (a version with a suffix such as
     `1.2.0-rc.1` is marked as a pre-release);
   - builds `kin` binaries for Linux (`x86_64`, `aarch64`, `armv7` and `riscv64`, static musl),
     macOS (`aarch64` and `x86_64`), FreeBSD (`x86_64`), and Windows (`x86_64`, `.zip`) and attaches
     them to the release, each with a `.sha256` file;
   - builds ready-to-flash firmware images (`rp2040`, `rp2350`, `nrf52840`, `heltec-v3`, `esp32c6`)
     and attaches them with `.sha256` files;
   - publishes the crates to crates.io in dependency order: `kin-crypto`, `kin-net`, `kin-std`, `kin-apps`,
     `kin-web`, `kin-cli`. Pushing the tag is the approval: nothing else gates it.
6. **Close the release issue.**

A published version can never be changed or reused. If a release is broken, yank it
(`cargo yank --version 1.2.0 <crate>`), fix it and release the next patch version.

## Release candidates for a major version

A major version (1.0.0 first) freezes the wire format and the API until the next one, so it is tried on real
nodes before it is tagged:

1. **Tag a release candidate** with `scripts/release.sh 1.0.0-rc.1`. It is published like any release, and
   marked as a pre-release on GitHub. Cargo only picks it for a dependency that names it.
2. **Run it for at least two weeks**, on:
   - two PCs on one LAN: discovery, `ping`, `msg`, `send`, `kin tun` with an SSH session left open;
   - two PCs that reach each other only through a relay on the internet, then directly after hole punching;
   - a session whose relay is stopped, to see it re-route;
   - the boards: a USB serial link, and LoRa over two radio hops;
   - a node on the candidate talking to a node on the previous candidate (and, from 2.0, on the last
     release). The interoperability job in CI checks the same against the last release tag.
3. **Record what was run** in the release issue's checklist, with anything that went wrong as its own issue in
   the version's milestone.
4. **If a frozen part has to change** ([spec §3](docs/spec/README.md#3-stability)), change it, tag the next
   candidate (`1.0.0-rc.2`) and start the two weeks again. Fixes that leave the format and API alone don't
   restart the period.
5. **Tag the release** (`scripts/release.sh 1.0.0`) once a candidate has run its two weeks without a change
   to a frozen part. Its notes are the candidates' notes together.

Minor and patch versions don't need a candidate.

## Publishing to crates.io

The `publish` job authenticates with [Trusted Publishing](https://crates.io/docs/trusted-publishing): each
crate's settings on crates.io name `vboucher07/kin` and the workflow file `release.yml` as its trusted
publisher, and the job exchanges the workflow's GitHub token for a short-lived crates.io token. No API token
is stored in the repository.

A crate version that is already on crates.io is skipped, so a release that failed partway (for example on a
crates.io rate limit) is finished by re-running the failed `publish` job.

A new published crate has to exist on crates.io before it can have a trusted publisher: publish its first
version by hand with `cargo publish -p <crate>`, add the trusted publisher in its settings, and add it to the
list in the `publish` job and in step 5 above.

## Version 0.1.0 and the first release

All six crates were published by hand at 0.1.0 from commit `eaadd43`, to reserve their names and set up
Trusted Publishing. 0.1.0 has no tag and no GitHub release. The first release is 0.2.0
(`scripts/release.sh minor`); its `CHANGELOG.md` section is `## [0.2.0] - YYYY-MM-DD` and its link points to
the `v0.2.0` tag.

Which part of the version to raise is in [CONTRIBUTING.md](CONTRIBUTING.md#versioning): from 1.0.0 on,
`major` for a release with breaking changes, `minor` for new features or a higher minimum Rust version,
`patch` otherwise.
