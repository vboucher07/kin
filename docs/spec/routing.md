# Routing

How Kin names destinations and gets packets to them. Rules marked *policy* describe what Kin's
nodes do; another implementation may choose differently and still interoperate. Everything else is
required.

## 1. Identities, names and addresses

An **identity** is a 32-byte seed; its Ed25519 key pair signs announces, and the same seed gives the
handshake's X25519 key (handshake.md §2). One identity can host many **destinations**, one per application
name.

```text
name hash    = BLAKE2s("kin/name" ‖ application name)[..8]
address (v1) = BLAKE2s("kin/dest" ‖ Ed25519 public key ‖ name hash)[..16]
```

A **version-2 address** also commits to the destination's post-quantum keys, so a quantum computer that
forges Ed25519 signatures still can't claim the address:

```text
derive(seed, label, n) = BLAKE2s(key = seed, label ‖ 0 (u32 LE)) ‖ BLAKE2s(key = seed, label ‖ 1 (u32 LE)) ‖ …, cut to n bytes
ML-KEM-768 key pair    = ML-KEM.KeyGen_internal(d, z), d ‖ z = derive(seed, "kin/mlkem768-v1", 64)
ML-DSA-65 key pair     = ML-DSA.KeyGen_internal(derive(seed, "kin/mldsa65-v1", 32))
dsa_hash               = BLAKE2s("kin/dsa-hash/1" ‖ ML-DSA verifying key)
post-quantum ID        = BLAKE2s("kin/pq-id/1" ‖ ML-KEM encapsulation key ‖ dsa_hash)
address (v2)           = BLAKE2s("kin/dest/2" ‖ Ed25519 public key ‖ post-quantum ID ‖ name hash)[..16]
```

An announce with cap bit 4 carries the post-quantum ID, and its address is the v2 one; otherwise v1.
Nothing on the wire says which version an address is: a node learns it from the announce. A
destination's ML-KEM key reaches an initiator in its key record (wire.md §7); for a v2 address the
initiator checks that `BLAKE2s("kin/pq-id/1" ‖ ek ‖ dsa_hash)` is the announced post-quantum ID.
Vectors: `name_hash.spec.example`, `bob.address_v1`, `bob.dsa_hash`, `bob.pq_id`, `bob.address_v2`.

## 2. Announces

A destination makes itself reachable by **announcing**: it sends an announce (wire.md §6) on its interfaces
from time to time, with a sequence number larger than its last one (Unix milliseconds). Nodes flood
announces, and each copy's path metric says how far it came.

A node receiving an announce:

1. Checks the signature over the signed part and that the public key converts to X25519 (handshake.md §2).
   Otherwise it drops the announce.
2. Derives the address (§1) and the **route** the copy came by: the interface and neighbour it arrived
   from, `hops + 1`, `cost +` the interface's cost, `rate = min(rate, interface rate)`, and the hop-recovery
   bit set if it was set or the interface recovers packets.
3. Keeps it if the sequence is newer than the one it holds. For the same sequence it keeps the cheaper
   route, and (*policy*) a second, wider route through another neighbour. An older sequence is ignored, as
   is one above 2⁶³ − 1.
4. For a destination it holds with a chain token, accepts a newer sequence only if its token continues the
   chain (§3).
5. (*policy*) Forwards a newer announce on its other interfaces, with the metric of its route, at most once
   per destination per forwarding interval; a node that only hosts endpoints doesn't forward.

The **app data** is the destination's to define (for example a display name); nodes pass it on unchanged.
Vector: `announce.bob` (sequence `1765400000000`, caps `03`, app data `hi`).

## 3. Hash-chain announces

An Ed25519 signature alone can be forged by a quantum computer, which could then announce a higher
sequence and take a destination's traffic. A destination with a v2 address may also prove each announce
with a **hash chain**: a value per 8-second slot, each the hash of the next, released in slot order. Only
the destination knows the values not yet released.

```text
slot          = sequence / 8 000          (the sequence of a chain announce is a multiple of 8 000)
v_s           = BLAKE2s("kin/announce-chain/1" ‖ address ‖ s (u32 LE) ‖ v_{s+1})
epoch of s    = s >> 22                   (2²² slots, about 388 days)
epoch k's top = BLAKE2s(key = chain key, "kin/announce-chain/top/1" ‖ address ‖ k (u32 LE))
chain key     = derive(seed, "kin/announce-chain-key/1", 32)
```

Epoch `k`'s chain starts from its top value, taken as the value of slot `(k + 1) · 2²²` (the next epoch's
first slot, never released in this chain); every slot of epoch `k` is a step down from the slot above. An announce for slot `s` carries `v_s` (cap bit 6). The chain key and how the destination computes
values are its own business; only `v_s` and the step are fixed.

A node that holds an announce with sequence `old` and token `t_old`, received `elapsed` ms ago, accepts a
newer announce with sequence `new` and token `t_new` only if:

- `new` is a chain announce (cap bit 6) whose slot `n` is above the old slot `o`;
- `n − o ≤ min(elapsed / 8 000 + 450, 65 536)` (450 slots is an hour of clock skew; 65 536 bounds the work);
- `n` is in a later epoch than `o`, or walking `t_new` down from slot `n` to slot `o` with the step above
  gives `t_old`.

The first announce a node hears is trusted as it is, as is the first one of each new epoch. Where a node
holds the destination's signed post-quantum record, that record's checkpoint closes the gap. Vectors:
`chain.step` (one step from slot 220 675 001's value `77…77` down to slot 220 675 000), and
`announce.bob_v2_chain`.

## 4. Relays and labels

A session through relays is set up by its handshake and then forwarded by **label switching**: relays never
decrypt.

**Initiation.** A node routes an initiation towards its destination by the route it learnt from announces
(or, for an initiation carrying an area, towards that area, §6). Each relay:

1. Adds 1 to `hops`, lowers the forward and reverse rates and the MTU to its links' (wire.md §5.1), and
   refuses (path refused, wire.md §7) if the minimum rate can't be met, the next hop's MTU is too small, the
   hop limit is reached or it has no route.
2. Allocates a **reverse label** and replaces the initiation's reverse label with it, remembering the label
   it replaced and the hop it came from.

**Response.** It travels back on the reverse labels. Each relay looks up the response's label, allocates a
**forward label**, replaces the response's forward label with it (remembering the one it replaced and the
hop it came from), writes the previous hop's reverse label into the `label` field and sends it on.

**Data.** A relay reads the label in the link-ID position of a data packet (and of trace requests), looks it
up, writes the label the next hop wants in its place, and sends the packet on. The last relay before an
endpoint writes that endpoint's own link ID, so endpoints see their link IDs.

Relay labels are 4 bytes: `[shard 1][slot index u16 LE][check 1]` (*policy*: a label's form is the relay's
business; only its length, 4, is fixed, so its neighbours can parse its packets). A relay accepts packets for
a label only from the hop the label is bound to: the reverse label from the next hop towards the destination,
the forward label from the previous hop. A label without traffic for the session idle timeout is freed. A
relay may refuse new sessions when the share of an interface given to relayed traffic is used up (reason 3,
busy).

## 5. Re-routes and hole punching

When a path breaks, the initiator moves its session to a new path with a **re-route** (wire.md §5.3), without
a new handshake: it sends a re-route initiation along a new route, and relays set up labels for it as for an
initiation. Both ends key it with the session's `path_key` (handshake.md §4):

```text
rk          = first output of HKDF(path_key, "kin reroute")
token(c)    = HMAC(rk, "token" ‖ c (u32 LE))[..8]
mac(kind,c) = HMAC(rk, kind ‖ destination address ‖ c (u32 LE))[..16]
```

The counter `c` is 1 for the first re-route and grows with each one, so tokens can't link two repairs. The responder
finds the session by the token, checks the MAC, and moves the session to the new path. Kinds: `init` and
`resp` move the session to the new path; `add-init` and `add-resp` add it as a second path (multipath). The
response carries `mac(resp, c)` or `mac(add-resp, c)`. A counter not above the last one accepted is refused.

**Hole punching**: to open a direct path through NATs, each end sends a punch (wire.md §9) with the session's
token `HMAC(rk, "punch")[..16]` straight to the other's public address (learned from PATH_HINT and echo
requests). A node that gets a punch with the right token for one of its sessions tries the sender's address
as a new path.

Vectors: `reroute.key`, `reroute.token.1`, `reroute.mac.init.1`, `punch.token`.

## 6. Areas

> **Experimental.** This part can change in a 1.x minor version ([README §3](README.md#3-stability)).

Large networks are split into **areas** (8-byte area IDs). Inside an area, announces flood as above. Between
areas, **boundary** nodes run a DHT (not in this version, README §3) that maps addresses to areas, and route
over a backbone by area:

- A destination that wants to be reachable from other areas sends **global** announces (flag G), naming its
  area. Boundaries publish them; other announces stay inside their area.
- An initiation for a destination in another area gets the destination's area ID added (hop bit 7) by the
  boundary where it enters the backbone. Backbone relays route it by that area ID, and inside the
  destination's area it is routed by address.
- A backbone relay that can route an area only back where it came from refuses with reason 6, so the hop
  before tries another way.
