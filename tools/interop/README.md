# Interoperability test

`run.sh` runs `kin` nodes of two builds against each other, to check that a change keeps the frozen parts of
the wire format ([spec §3](../../docs/spec/README.md#3-stability)) working with an older release.

```sh
cargo build --release -p kin-cli && cp target/release/kin /tmp/kin-new
git worktree add /tmp/kin-base v1.0.0 && (cd /tmp/kin-base && cargo build --release -p kin-cli)
sudo tools/interop/run.sh /tmp/kin-base/target/release/kin /tmp/kin-new
```

It needs root (network namespaces) and iproute2. Four namespaces: endpoints A and B, joined only through
two relays. For each mix of the two builds as endpoints and relays, A pings B (with and without early
data), sends it a message and a file; then again with `pq-auth off` and `address-v2 off`. Last, a relay
is stopped during a transfer, and the session must re-route through the other one.

CI runs it on every pull request (job "Interoperability with the last release") against the newest
`v1.x` tag, or the base branch before 1.0.0. Experimental parts are not covered.

`INTEROP_ONLY=reroute` runs only the re-route checks, and `INTEROP_TAIL=N` prints the last `N` lines of
each node's log on a failure (default 20).
