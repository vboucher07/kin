# Releasing

Releases follow [Semantic Versioning](https://semver.org/); [CONTRIBUTING.md](CONTRIBUTING.md#versioning)
says which part of the version a change bumps. All published crates (`kin-crypto`, `kin-net`, `kin-std`,
`kin-apps`, `kin-web`, `kin-cli`) are released together at the workspace version.

## Steps

1. **Open a release issue** ("Release 0.2.0") and collect the pull requests that go in.
2. **Prepare the release in one pull request** linked to that issue:
   - set `version` under `[workspace.package]` in `Cargo.toml`, and the same version for every crate under
     `[workspace.dependencies]`;
   - run `cargo update --workspace` so `Cargo.lock` matches;
   - in `CHANGELOG.md`, rename `## [Unreleased]` to `## [0.2.0] - YYYY-MM-DD`, add an empty
     `## [Unreleased]` above it, and update the links at the bottom: `[Unreleased]` compares
     `v0.2.0...HEAD`, and `[0.2.0]` compares the previous tag with `v0.2.0` (the first release links to its tag);
   - check that `cargo publish --dry-run -p <crate>` passes for each crate, in the order of step 4.
3. **Merge it, then tag the merge commit** on `main`:
   ```sh
   git switch main && git pull
   git tag -a v0.2.0 -m "Kin 0.2.0"
   git push origin v0.2.0
   ```
4. **The tag runs `.github/workflows/release.yml`**, which:
   - checks that the tag matches the workspace version and that `CHANGELOG.md` has a section for it
     (`scripts/changelog-section.sh`);
   - runs the full CI;
   - creates the GitHub release, with the changelog section as its notes (a version with a suffix such as
     `0.2.0-rc.1` is marked as a pre-release);
   - builds static `kin` binaries for Linux (`x86_64` and `aarch64`, musl) and attaches them to the release
     as `kin-<version>-<target>.tar.gz`, each with a `.sha256` file;
   - publishes the crates to crates.io in dependency order: `kin-crypto`, `kin-net`, `kin-std`, `kin-apps`,
     `kin-web`, `kin-cli`. Pushing the tag is the approval: nothing else gates it.
5. **Close the release issue.**

A published version can never be changed or reused. If a release is broken, yank it
(`cargo yank --version 0.2.0 <crate>`), fix it and release the next patch version.

## First publish

crates.io Trusted Publishing can only be set up for a crate that already exists. For the first version, a
maintainer publishes each crate once by hand with an API token, in the order above, then adds this
repository's `release.yml` as a trusted publisher in each crate's settings on crates.io. Every later release
goes through the workflow.
