<!--
Every pull request is linked to at least one issue. Use "Closes #N" when this PR finishes the issue,
"Refs #N" when it is part of it. CI fails without a link.
-->

Closes #

## Summary

<!-- What changes and why. One change per pull request. -->

## Compatibility

- [ ] No wire format, handshake or public API change
- [ ] Wire format or handshake change (spec, `vectors.txt` and `check.py` updated)
- [ ] Public API, CLI or config change (book and CHANGELOG updated)

## Testing

<!-- What you ran: the checks in CONTRIBUTING.md, plus Kani, Lean, Tamarin, xcheck, netcmp or
hardware tests if they apply. Tick only what you actually ran. -->

- [ ] `cargo fmt --all --check`, `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] Endpoint and no_std builds
- [ ] Other:

## Changelog

- [ ] Added an entry under `[Unreleased]` in `CHANGELOG.md` (or this change needs none: docs, CI, tests)
