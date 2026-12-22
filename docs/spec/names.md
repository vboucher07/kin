# Global names

> **Experimental.** This part can change in a 1.x minor version ([README §3](README.md#3-stability)).

Global names (`café.qc.ca`, `5145551234.tel.ca`) lead to site keys through **grants**: each zone signs, for one
label, "this label → this key, until this date", and logs what it signs. This page gives the formats and
the rules a client checks. The code is `crates/kin-apps/src/zone/` (sans-I/O), `crates/kin-web/src/zone.rs` and
`emergency.rs` (the client), and `crates/kin-cli/src/zone.rs` (`kin zone`, `kin resolve`, `kin dial`,
`kin emergency`).

Site records, site IDs, hints and the `kin.web` protocol are implemented in `crates/kin-apps/src/web/`.

## 1. Encodings

- **Fields** are `id:varint len:varint value[len]`, the encoding of `kin.web` headers:
  unknown ids are skipped, an integer field holds one minimal varint, a key or hash field 32 bytes, text
  UTF-8. Varints here are LEB128 (7 bits a byte, least significant first, minimal), as in `kin.web`.
- **A signed object** is `magic[4] ‖ version:varint (0) ‖ len:varint ‖ body[len] ‖ sig[64]`, where `body` is
  fields and `sig` is Ed25519 over `tag ‖ body`. The magic and tag are per object:

| Object | Magic | Tag | Signed by |
|---|---|---|---|
| Grant | `KING` | `"kin.zone.grant\0"` | the zone's key (`granter`) |
| Recovery request | `KINR` | `"kin.zone.recover\0"` | the grant's recovery key |
| Cancel | `KINC` | `"kin.zone.cancel\0"` | the current holder |
| Claim | `KINK` | `"kin.zone.claim\0"` | the key that wants the name (§12) |

## 2. Labels and names

A name is labels separated by `.`; a client normalises each label before anything else (Unicode 16, as
implemented by the Rust crates `unicode-normalization` 0.1, `unicode-script` 0.5 and `unicode-security` 0.1):
1. An ASCII `xn--` prefix (any case) is punycode (RFC 3492): decode it. A decoded label that is all ASCII
   is refused.
2. NFKC (compatibility forms fold: `ﬁ` → `fi`, fullwidth `Ａ` → `A`), then lowercase (Unicode
   `to_lowercase`), then NFC.
3. Each character is a letter or digit (Unicode `Alphabetic` or `Numeric`), `-`, or a combining mark that
   follows another character. Anything else (spaces, `_`, joiners, symbols) is refused.
4. **One script per label**: the characters' `Script_Extensions` share at least one script (UTS #39
   "single-script"; `Common` and `Inherited` go with any, and Japanese may mix Han, Hiragana and Katakana).
   `раypal` (Cyrillic `р`, `а` with Latin) is refused.
5. No `-` at either end, and not `--` in positions 3–4 (reserved for encodings).
6. At most 63 bytes in its DNS spelling; a whole name at most 253.

The **DNS spelling** of a label is itself if ASCII, else `xn--` and its punycode. A label's **variant**
folds Latin accents only: each Latin letter loses its combining marks (NFD, marks dropped, NFC), and `æ` →
`ae`, `ß` → `ss`, `ø` → `o`, `đ` → `d`, `þ` → `th`, `ð` → `d` (the table in `label.rs`). Other scripts are
unchanged (Cyrillic `й` is not `и`). Its **skeleton** is the UTS #39 skeleton of its variant, lowercased,
then `rn` → `m`, `vv` → `w`, `cl` → `d`, `0` → `o`, `1`/`i`/`|` → `l`, `5` → `s`. A registry refuses a label
whose variant or skeleton equals that of a label another key holds, across scripts
(Cyrillic `сосо` against Latin `coco`); a client warns when a new name's skeletons equal those of a name the
user pinned.

**Scripts a zone grants** are its own policy: each script of a label (its characters' scripts other than
`Common` and `Inherited`, by lowercase Unicode name: `latin`, `cyrillic`, `han`, `hiragana`, …) must be in
the registry's list (default `latin`). Clients accept any script.

**Reserved.** The top-level names `home`, `test`, `example`, `invalid`, `localhost` never resolve globally. The
service names `web mail chat call files api status support emergency` are reserved in every zone: a
registry doesn't grant them, and `call.café.qc.ca` names `café.qc.ca`'s `call` service. In a zone named
`tel` or `tel.*`, only numbers are granted: 3 to 15 ASCII digits.

## 3. Grant

| Id | Field | |
|---|---|---|
| 1 | zone | text: the zone's name (`qc.ca`) |
| 2 | granter | the zone's Ed25519 key |
| 3 | label | text, normalised (§2); a grant whose label isn't is malformed |
| 4 | holder | the holder's site key (its site record must claim the name, §6) |
| 5, 6 | issued, expires | unix seconds; `expires ≥ issued` |
| 7 | recovery | optional: a key that may move the name (§5) |
| 8 | kind | 0 new or renewal, 1 handover, 2 recovered, 3 reassigned |
| 9 | previous | optional: the previous holder's key (kinds 1–3) |
| 10 | hint | repeated: `<52 base32 node key>@<location>`, where the holder's serving nodes are |

At most 4 096 bytes. The grant's name is `label.zone`.

## 4. The zone's log

Every zone logs every grant, recovery request and cancel it accepts, in order, as an RFC 9162 Merkle tree
with BLAKE2s: `leaf = BLAKE2s(0x00 ‖ entry)`, `node = BLAKE2s(0x01 ‖ left ‖ right)`, the empty tree's root
`BLAKE2s()`, and the RFC's split (the largest power of two below the size). Inclusion and consistency
proofs, and their checks, are RFC 9162 §2.1.3–2.1.4 with this hash.

A **tree head** is fields `1 size`, `2 root` (32 bytes), `3 time` (unix seconds), `4 sig` (64 bytes), the
signature by the zone's key over `"kin.zone.head\0" ‖ size (u64 BE) ‖ root ‖ time (u64 BE)`.

A **proven grant** is fields `1 grant` (its signed bytes), `2 index`, `3 head` (a tree head), `4 path`
(repeated, 32 bytes each, at most 64). A client checks, for a grant asked of zone `Z` with key `K` for label
`L`: the grant decodes and its signature checks; `zone = Z`, `granter = K`, `label = L`; the head's
signature by `K` checks; and `leaf(grant)` is at `index` in the tree of `size` with `root`.

## 5. Changes of holder

What a client that pinned the previous holder does is decided by the grant:

| Kind | Issued when | A client that pinned `previous` |
|---|---|---|
| 0 new | first grant, or a renewal to the same key | — |
| 1 handover | the holder signed over to a new key: the site record's rotation signature (Ed25519 by the old key over `"kin.site.rotate\0" ‖ new key`) | follows, updates the pin |
| 2 recovered | the recovery key asked, and the delay passed without a cancel | follows, updates the pin, tells the user |
| 3 reassigned | the name lapsed more than 90 days ago, or the registry decided | warns, doesn't load |

A site record rotated by its own key (`rotated_from`, signed by the pinned key) counts as a handover.

**Recovery.** A recovery request has fields `1 zone`, `2 label`, `3 new key`, `4 time`, `5 signer`; a cancel
the same, with `3` the holder's own key. The registry logs a request signed by the grant's recovery key
whose time is within a day before or an hour after its clock; it takes effect **7 days** after its time
unless the holder logs a cancel first, and the registry then grants the name to the new key as kind 2.
Because requests are logged, a pending recovery is public for its whole delay.

**Grace.** A name that expired is held for its holder for **90 days**; after that another key may get it
(kind 3).

## 6. Resolving

1. **The root list** (§8) gives the top-level zone's key and hints. A name whose top-level label isn't in it
   is not global: a `_kin` DNS domain while DNS exists.
2. **Walk down**: with the current zone `Z` (key `K`, hints `H`) and the next label `L` to its left, unless `L`
   is a service name, get `K`'s site record (from `H`, the cache, or the DHT), check it claims `Z` (`Z` among
   its `domain` fields), and ask its serving nodes (the record's own label) `get /.grant/<L in DNS
   spelling>` over `kin.web`. `ok`: a proven grant, checked as in §4; then `Z ← L.Z`, `K ← holder`, `H ←
   hints`. `not found`: `L` and the labels left of it are the holder's own.
3. **Validity**: a grant issued more than an hour in the future is refused; an expired one is refused
   unless the user pinned its holder for that name (then accepted, with a note). At most 8 grants.
4. **The holder** `K` holds `Z`. Its site record must claim `Z`. The pin for `Z` is checked as in §5; a new
   name is pinned.
5. **The service**: walk the site record's labels for `<service>.<own labels>`, then for
   `<own labels>`.

A client may cache proven grants while current, and use them without asking (a cut-off place keeps
resolving the names it has seen).

## 7. A zone's paths

A zone is a site whose `kin.web` serving nodes answer, to anyone:

| Request | Answer |
|---|---|
| `get /.grant/<label>` | `ok` with the label's current proven grant, or `not found` |
| `get /.log/head` | `ok` with the current tree head |
| `get /.log/consistency/<m>/<n>` | `ok` with the consistency proof between the log's first `m` and first `n` entries (`m ≤ n ≤` the head's size): 32-byte hashes, concatenated |
| `get /.log/entries/<i>` | `ok` with up to 256 entries from index `i`, within the head's size, each as `len:varint ‖ entry` |
| `submit /.recover` (body: a recovery request or cancel) | `ok` when queued for the registry's next log entry |
| `submit /.claim` (body: a claim, §12) | `ok` when queued for the registry's next tick |

A head covers the whole log: the registry signs one after each change, so serving nodes need no key.

## 8. Root list

`"KINL" ‖ version:varint (0) ‖ len:varint ‖ body[len] ‖ count:varint ‖ (index:varint ‖ sig[64]) × count`,
each `sig` Ed25519 by keyholder `index` over `"kin.root\0" ‖ body`. The body's fields:

| Id | Field | |
|---|---|---|
| 1 | serial | higher replaces lower |
| 2 | issued | unix seconds |
| 3 | threshold | k, 1 ≤ k ≤ n |
| 4 | keyholder | repeated: the n keys |
| 5 | zone | repeated, fields `1 name` (a normalised label), `2 key`, `3 hint` (repeated) |
| 6 | dial | repeated, fields `1 code` (digits), `2 zone` (repeated): the zones that hold that dialling code's numbers |

A shipped list counts when k distinct keyholders of its own signed it. A newer list replaces it only when
signed by k of the **installed** list's keyholders, and by its own k of its own.

## 9. Numbers

`resolve_dial(input, home)`: spaces, `-`, `.`, `(`, `)` are dropped. Without a leading `+`, the emergency
numbers `911 112 999 000 110 119` ask the area (§10); other digits `d` (3–15 of them) are `d.<home>`, home
being the phone's `tel` zone. With `+`, the first 1–3 digits that are a dialling code of the root list pick its
zones, and the rest `r` (3–15 digits) gives `r.<zone>` for each, in order.

## 10. Emergency

A node configured `emergency <TOWN>` announces the area-local destination `kin.emergency`. On a session to it,
any message is answered with one message: the town's name. A phone asks the nearest such destination heard,
resolves the town's `emergency` service (§6), and remembers the town; when no node answers, it tries the towns
it remembers, newest first.

## 11. DNS on the TUN

`kin tun` answers DNS (UDP, its own TUN address, port 53) for names ending in `home` (the alias file), site
IDs, and names under the root list's zones: the AAAA record is the `fd…` address of the first serving node's
`kin.ip` destination; other record types get an empty answer. An unknown `.home` name is NXDOMAIN; anything
else, and any name that fails, is forwarded unchanged to the upstream server. With systemd-resolved, the TUN
link gets this server for `~home` and `~<zone>` of each top-level zone.

## 12. Claims by proof of control

While DNS and the phone network exist, whoever controls a DNS name or a phone number can claim the same name
so that the two namespaces agree. A **claim** (`KINK`) has fields `1 zone`, `2 label` (normalised), `3 holder` (the
key that wants the name, which signs the claim), `4 recovery` (optional), `5 time` (unix seconds), `6 proof`
(0 DNS, 1 number) and `7 code` (text, numbers only). The registry acts on a claim whose time is within a day
before or an hour after its clock:
- **DNS**: the TXT records at `_kin.<label>.<zone>` (the DNS spelling) include one that names the holder's
  site (`kin1 site=<site ID>`).
- **Number**: the label is a number. A claim without a code makes the registry send one to the number;
  the code is `BLAKE2s("kin.zone.code\0" ‖ zone seed ‖ len‖zone ‖ len‖label ‖ len‖holder ‖ window (u64
  LE))`, its first 4 bytes as a little-endian u32 modulo 10⁶, six digits, where `window = time / 900` and
  each `len` is a u32 LE. A claim with the code of the current or previous window is proven; 5 wrong codes
  lock the number for the window.

A proven claim is granted like a grant (§2's rules, the zone's scripts, look-alikes), and wins over a label
another key holds: the grant is then kind 3, reassigned, so clients that pinned the old holder warn.
Claims aren't logged; the grants they lead to are.

## 13. Log gossip

A client keeps, per zone key, the newest tree head it has seen. A grant arrives with a head (§4); against
the kept one:
- the same size and root: nothing to do;
- the same size, another root: **a fork**. Both heads, signed by the zone, are the evidence; the client keeps
  them and refuses the zone's grants;
- other sizes: the client asks for the consistency proof between them (§7, or through the boundary, §14).
  A proof that checks makes the larger head the kept one; one that fails is a fork. A proof that can't be
  fetched (offline) changes nothing.

A **monitor** (a holder watching its names) reads the whole log (`/.log/entries/`), checks its root equals
the signed head, checks the head it kept is a prefix, and lists the grants and pending recoveries.

## 14. The area's name service

A node configured `names on` (a boundary) announces the area-local destination `kin.names` and answers
`kin.web` requests on it:
- `get /.resolve/<name>` (DNS spelling): it walks the name (§6) with its own cache, and answers `ok` with
  a **bundle**: `"KINB" ‖ version:varint (0) ‖ steps:varint ‖ (zone ‖ label ‖ proven)×steps ‖ record`, each
  part `len:varint ‖ bytes`, `proven` empty when the zone had no grant, `record` the holder's signed site
  record. At most 10 steps and 64 KiB.
- `get /.consistency/<zone>/<m>/<n>`: the zone's consistency proof, fetched from the zone (§7).

A client asks such a node first and checks everything as if each zone had answered: the steps must be the
grants §6 asks for, in order; each proven grant and head is checked (§4, §13); the record must be the
holder's, current, and claim the name. A node that is down or answers wrongly is skipped, and the zones
are asked directly. The node learns which names its area looks up (as an ISP's resolver does), nothing
more: it can't forge an answer.

## 15. Display names and renames

Two optional fields of a site record:

| Id | Field | |
|---|---|---|
| 9 | display | text, 1–64 characters, no control, zero-width or bidirectional-override characters, no leading or trailing spaces: the name the holder goes by |
| 10 | moved to | text, a normalised global name: the site was renamed |

A client shows the display name next to the name and its grantor, never alone (`Café Olimpico ·
olimpico.ca · granted by .ca`). Resolving a name whose holder's record has `moved to` (with no labels of the
holder's own left) resolves the new name instead, with a notice; at most 4 moves, and never a loop.



## 16. Graph fields

Three optional fields of a site record describe a robot, a lab or another group of graph nodes
(graph.md §5):

| Id | Field | |
|---|---|---|
| 11 | graph node | fields `1 address` (16 bytes, a `kin.graph` destination) and `2 role` (text, optional, one name segment, graph.md §2); repeated |
| 12 | time source | 16 bytes: the `kin.graph` address of the site's time source, which serves `kin/time` (graph.md §11) |
| 13 | types | 16 bytes: the hash of the site's type bundle |

A record with a malformed graph field is refused like any malformed record.