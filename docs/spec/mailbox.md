# Offline mailbox v1

> **Experimental.** This part can change in a 1.x minor version ([README §3](README.md#3-stability)).

A home daemon announces `kin.mailbox`. A client pins that service address and
asks on wake. No recipient announcement or online key lookup is required.
The sender obtains the recipient's Ed25519 public key out of band. The inbox
address is the v1 `kin.node` destination derived from that key. Use the
[deposit capability](capabilities.md) for `mailbox:<lowercase inbox hex>`
with action 0x40 and the daemon's service address as audience.

## Sealed value

All integers are little-endian. Concatenate the following in order.

| Field | Bytes |
|---|---:|
| ASCII KMB1 | 4 |
| Inbox | 16 |
| Sender Ed25519 public key | 32 |
| Exclusive expiry, Unix seconds | 8 |
| Fresh ephemeral X25519 public key | 32 |
| Encrypted message and sender signature | 65–832 |
| ChaCha20-Poly1305 tag | 16 |

The first 92 bytes form H. Sign H followed by the 1–768 message bytes with
the sender identity. Append the 64-byte signature to the message. Use a
fresh random ephemeral secret for every seal. Compute X25519 with the
recipient's converted identity key and reject an all-zero shared secret.
Use the first output of Kin HKDF2 with chaining key BLAKE2s("kin/mail/1" ‖ H)
and the shared secret as input. Seal once with nonce zero and H as associated
data. The recipient checks the inbox, tag, sender signature and expiry.
A device without a clock relies on the configured home for expiry. The
recipient should check the sender against application policy before acting.

The home sees both peers, routing, sizes, timing, expiry and deposit grants.
It cannot read the payload. Compromise of the recipient's long-term key
can expose past boxes. An untrusted home can drop or replay messages.
Applications must deduplicate by BLAKE2s(box) before irreversible actions.

## Exchange

Each frame is one reliable Kin message on an established authenticated
session. Send one request at a time. Reject unknown operations, invalid
lengths and trailing data. Decimal operation codes occupy one byte.

| Request | Successful response |
|---|---|
| 1 ‖ token length u16 ‖ token (1–1024 bytes) ‖ box | 0 |
| 2 ‖ recipient Ed25519 key (32 bytes) | 4 ‖ box, or 5 if empty |
| 3 ‖ BLAKE2s(box) (32 bytes) | 0 |

6 means denied or invalid, 7 means full and 8 means storage failure.
Deposit checks the session initiator against both the sender and grant,
including revocations. Require now < expiry ≤ now + 604800. Charge the
sealed length against 64 MiB per inbox and 8 MiB per authenticated sender
per inbox by default. Reap expired entries before enforcing quotas.

Pickup checks the session's authenticated X25519 key against the converted
recipient key. Acknowledge only after local acceptance. Only the last value
offered to this session can be acknowledged. Disconnect leaves unacknowledged
values available for retry. Repeat until empty. Delivery is at least once
until expiry. Clients can explicitly discard an unreadable value by acknowledging
its digest. No command is executed by the mailbox.

## Vectors

[mailbox-vectors.txt](mailbox-vectors.txt) uses Alice and Bob from routing,
ephemeral secret 33 repeated 32 times (hex), expiry 2000000000 and ASCII
`wake`. The pickup uses Bob's key. The acknowledgment covers the complete box.
