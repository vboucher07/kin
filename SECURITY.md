# Security policy

## Status

`kin-crypto` and `kin-net` were written for this project and have not been audited by a third party. Parts of
the protocol and code are machine-checked (see the
[security chapter](docs/book/src/security/model-and-proofs.md) of the book), but that does not replace an audit.
Do not use Kin where a security bug would cause serious harm.

## Reporting a vulnerability

Report vulnerabilities privately through GitHub's security advisories:
<https://github.com/vboucher07/kin/security/advisories/new>. Do not open a public issue.

Please include:

- what the problem is and what an attacker can do with it;
- how to reproduce it: a test, packet bytes or a fuzzer input if you have one;
- the affected crates, versions or targets.

You will get an answer within 72 hours. We will agree on a disclosure date with you and credit you in the
release notes unless you prefer otherwise.

## Supported versions

Only the latest release receives fixes until 1.0.

## Known limits

These are properties of the design, documented in the book, and not vulnerabilities:

- Early data (`connect_early`, `kin ping <address> early`) has no forward secrecy and is open to
  key-compromise impersonation. It is opt-in and meant for requests that are safe to repeat.
- There is no per-session ML-KEM key. A recorded session is protected against a future quantum computer only as
  long as the responder's identity seed stays secret.
- With suites 1 and 3, an attacker with a quantum computer can impersonate an initiator. Suites 5 and 7 (the
  default on PCs) prevent this.
- Kin does not provide anonymity. An observer who sees several links can match traffic by timing and size.
- Microcontroller builds without the `pq` feature use only the classical suites.
