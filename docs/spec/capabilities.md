# Offline capability tokens

> **Experimental.** This part can change in a 1.x minor version ([README §3](README.md#3-stability)).

Version 1 is implemented in `kin-net`, the token CLI and protected forwarding.
Graph and mailbox presentation below describe integration requirements.
A token names a holder. Copying the bytes gives
another identity no permission.

## 1. Trust and scope

The verifier configures an issuer's Ed25519 public key for a specific audience, resource
and set of actions. A token cannot add a trust anchor. The audience is the 16-byte Kin
destination address of the service checking the request. A site with multiple destinations
issues separate tokens for each verifier in this version.

| Resource | Action bits (hex) | Interpretation |
|---|---|---|
| `graph:<path>` | `01` publish, `02` subscribe, `04` call, `08` act | Path relative to the graph destination, including any site-local prefix |
| `forward:<name>` | `10` TCP, `20` UDP | Named rule on the exit, binding transport, host and port |
| `mailbox:<address>` | `40` deposit | Exactly 32 lowercase hex digits identifying the recipient |

The resource is ASCII, 1–160 bytes including the prefix. Graph paths follow
[graph §2](graph.md#2-names). In a grant only, a final `/*` matches exactly one
additional segment and `/**` matches zero or more. The fixed prefix must contain at least
one segment. The entire pattern counts toward the graph path limits. Other catalog search
patterns are outside this version. A forwarding name is one literal graph segment.
A request always names a concrete resource. Compare validated segments byte for byte.
Reject empty segments, escaped forms, unknown prefixes and mismatched or zero action masks.

## 2. Encoding

A token is `"KCAP" ‖ 01 ‖ count:u8 ‖ link[count]`, root first, with 1–4 links and
at most 1024 bytes in total. All fixed-width integers are little-endian. Each link is
the following body followed by a 64-byte Ed25519 signature.

| Field | Bytes | Meaning |
|---|---:|---|
| issuer | 32 | Ed25519 verification key |
| holder | 32 | Ed25519 key of the grantee |
| audience | 16 | Service destination |
| serial | 16 | Unique grant identifier chosen by this issuer |
| actions | 1 | Allowed operations from §1 |
| expires | 8 | Exclusive Unix second, zero for no expiry |
| depth | 1 | Remaining delegations, at most 3 |
| length | 1 | Resource byte count |
| resource | length | Scope from §1 |

Sign the exact bytes `"kin/cap/1" ‖ parent ‖ body` with pure Ed25519.
For link zero, `parent` is 32 zero bytes. For every following link, it is
`BLAKE2s("kin/cap/link/1" ‖ preceding_body ‖ preceding_signature)`.
The count is outside the signed message so a holder can append a grant. The signature
on each preceding link binds its own parent. A prefix is usable only by its own final
holder. Reject incorrect magic or version, malformed keys, invalid lengths, truncated
links and trailing bytes. Bound the complete input before processing any link.

## 3. Delegation and use

1. Require a completed authenticated session. Compare the first issuer with the
   configured key and check its scope against local policy. Check every signature
   once using that link's issuer. Require the expected audience on every link.
2. Each later issuer must equal the previous holder. The previous depth must be
   positive and the child depth strictly smaller. Child actions must be a subset.
   A finite parent requires a finite child expiry no later than its own.
3. Exact resources can only be repeated. A graph wildcard can be repeated or replaced
   by a matching concrete path. A recursive wildcard can also become either wildcard
   under the same or a longer literal prefix. Compare whole segments, so `arm`
   cannot match `arm2`. Apply the same scope inclusion rule to the root policy.
4. Reject a revoked or expired link anywhere in the chain (§4). Require the final
   holder's Ed25519 key converted to X25519 as in the handshake to equal the
   session's authenticated initiator static key. Reject a missing key or failed
   conversion. Enforce any configured post-quantum peer identity separately.
5. Match the actual operation and resolved resource against the final grant.
   Recheck on each request and terminate continuing access at expiry or revocation.
   Do not authorize early data. A result request or cancellation must also belong to the
   original caller. Quotas and other local limits still apply.

## 4. Time and revocation

A verifier with a trusted clock requires `now < expires` for each finite link.
A device may instead advance a signed home-node time sample with monotonic elapsed
time. Accept only fresh samples bound to the configured home identity, with a
persisted increasing sequence and a bounded time error. Use the upper time bound
for expiry. After a restart without a trustworthy time bound, accept only chains
in which every expiry is zero. An ordinary announce sequence alone is insufficient.

Each issuer publishes a complete signed list. Its body is
`"KCRL" ‖ 01 ‖ issuer[32] ‖ generation:u64 ‖ count:u16 ‖ serial[count][16]`.
Serials are strictly increasing in byte order. Sign `"kin/cap/revoke/1" ‖ body`
and append the 64-byte signature. Check this signature at installation, persist the
highest generation and list together and reject rollback. Start with a provisioned
list (possibly empty) for each issuer. Reject unknown list state. Never reuse a
serial or remove a revoked serial while its grant could still be accepted.
Offline devices learn about new revocations only at the next list update. Prefer
short expiries where time is available. The issuer exports snapshots for offline
distribution. The administrator installs them with `kin token install`.

A signed time sample is a `kin.clock` announce with exactly eight application
bytes carrying little-endian Unix milliseconds. `kin token clock` exports one
such announce. Persist the highest accepted sequence per trusted home node.
`home_time` adds the caller's bound on age and clock error before converting
to seconds. A valid signature alone cannot establish freshness.

## 5. Presentation

- Graph subscribers use the token bytes in `SUBSCRIBE`. Calls and action requests
  use the existing token field in [graph §10](graph.md). Resolve numeric IDs through
  the current catalog before checking the path. A publish permission covers offering
  a topic again through a repeater.
- A protected forward listener accepts `"KINP" ‖ 02 ‖ kind:u8 ‖ name_len:u8 ‖ name
  ‖ token_len:u16 ‖ token` before any payload. Kind 0 is TCP and 1 is UDP. Select
  the local rule by name, check the grant, then connect to the configured target.
  Use the existing status byte. Reject legacy version 1 on a protected listener.
- A mailbox checks the deposit grant for the envelope's recipient before storage.
  The mailbox protocol defines its enclosing message separately.

## 6. Interoperability cases

[capability-vectors.txt](capability-vectors.txt) uses public test seeds with the
byte 1, 2 or 3 repeated 32 times for the root, delegate and caller. Audience bytes
are `00` through `0f`. Serials repeat `11` and `22` (hex) respectively. The root
allows publish and subscribe on `graph:arm/**` until 2,000,000,000 with depth 1.
The child allows subscribe on `graph:arm/joint` until 1,900,000,000 with depth 0.
The out-of-scope child instead requests `graph:arm2/joint`. The generation 1 list
`cap.revoked` revokes the first serial under the root key.
Provision matching root policy and empty revocation lists unless stated otherwise.

| Test with the delegated token | Expected |
|---|---|
| Caller subscribes to `arm/joint` at 1,899,999,999 | Accept |
| Same request at 1,900,000,000 or with no time | Reject |
| Caller publishes or requests `arm/joint2` | Reject |
| Delegate presents both links, or caller presents only the first | Reject |
| Different destination, missing initiator key, or revoked parent serial | Reject |
| Replace the child with the signed out-of-scope child (`cap.broader`) | Reject even though the signature verifies |
| Append a zero byte or truncate the last signature by one byte | Reject |
