# ACT-Omega × MIKAYA — public interoperability lab

This self-contained public example contains only the necessary already-public protocol dependencies, synthetic examples, tests and fixed-schema fixture receipts. No actual owner configuration, private project state, keys, endpoint, personal information or live authorization is needed. This is an additive public boundary, not a claim to remove historical contents elsewhere in the repository.

## Run on your own machine

Use a reviewed checkout of this repository. Basic examples require Node.js 22+ on POSIX Linux or Termux. Hybrid TLS additionally requires Node/OpenSSL support for X25519MLKEM768 and the OpenSSL CLI. No npm dependencies, production credentials, external service or Wi-Fi required.

```sh
cd examples/act-federation-lab
sha256sum -c SHA256SUMS
node --test test_example.cjs
node example.cjs
node hybrid-tls-lab.cjs
```

The last command fails rather than silently falling back if hybrid TLS is unsupported. It uses a temporary loopback-only listener and disposable certificates. The basic example verifies signed invitation/reply, wrong-pin and cross-invite replay refusal, dot product (32), SHA-256 challenge, signed receipt, tampering and unauthorized capability refusal. It never admits a real peer. The hybrid example verifies mutual TLS 1.3 restricted to X25519MLKEM768, rejects untrusted client and server certificates, absent client certificate and a classical-only offer. This is hybrid key establishment, not a post-quantum certificate signature migration.

The four dependency sources come unchanged from public commit 25eb7e921bbfcda6545e6fe3b2fb173a56d0f324. Both examples and two regression tests were executed on native F110 on 2026-12-03. The included receipts report only fixed schema fields, booleans and scope labels. No actual owner signature, external admission, settlement or production security certification is claimed.

## Real operator setup

Use the [separate owner onboarding handoff](../../engineering/federation/live/act-owner-handoff-20261203/README.md) to generate private placeholder configuration and sign the review intent. Each operator provides their actual backend, key and password locally. The existing independent reviewer, owner grant and broker remain mandatory. The example does not replace these. Never commit filled configuration, credentials, private endpoints, identifiers, raw telemetry, signed private state or keys. Public evidence should be limited to consented source, tests, scope and sanitized receipts. Real final acceptance must be independently verified and signed by each appropriate human authority.

The public lab is not a production listener or failover daemon; it leaves existing services unchanged.
