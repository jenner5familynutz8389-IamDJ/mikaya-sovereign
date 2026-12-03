# Cryptographic agility and post-quantum qualification — 2026-12-03

## Standards and current evidence

NSA's December 2, 2026 [advisory](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/) urges accelerated migration for national security systems and calls out firmware roots of trust. [NIST IR 8547 final](https://csrc.nist.gov/pubs/ir/8547/final) provides a transition roadmap. [NIST FIPS 203/204/205](https://csrc.nist.gov/News/2024/postquantum-cryptography-fips-approved/) standardize ML-KEM key establishment, ML-DSA and SLH-DSA signatures. [RFC 10024](https://www.rfc-editor.org/info/rfc10024/) defines TLS 1.3 hybrid groups including X25519MLKEM768. Using these standards is not equivalent to a validated cryptographic module or certified system.

Reports of early Bitcoin outputs moving on December 3 are consistent with custody migration, but owner intent and a cryptographic break are not proven. P2PK exposes the public key directly; hashed SegWit outputs reduce pre-spend exposure but reveal public keys/scripts at spend and still depend on classical signatures. Taproot output keys are exposed. [BIP 360](https://bitcoin.org/bip/360/) is a proposal, not proof of activated post-quantum spending rules. No wallet transfer, fund freezing, economic policy or change to consensus is authorized by this project.

## Native F110 scoped results

- Node v26.13.1 / OpenSSL 3.6.5: disposable ML-KEM-768 encapsulate/decapsulate matched, 1088-byte ciphertext.
- Disposable ML-DSA-65 sign/verify matched; altered message rejected; 3309-byte signature.
- Actual isolated loopback TLS 1.3 negotiation restricted to X25519MLKEM768, certificate hostname and trust validation succeeded. Exit 0.
- Original signed Spark v2 and live federation sources/keys were not modified. These tests do not establish production mutual TLS, peer support, FIPS validation, OEM AVB migration or long-term cryptographic security.

The two sanitized native fixture receipts are adjacent. No private key or certificate from the disposable tests is retained in the public package.

## Acceptance stages for F110 and ACT

1. Inventory versioned algorithm use and key roles: human approval/Spark, federation Ed25519 signatures, TLS certificate and key exchange, audit chain, AHAVA/CSOB, APK signatures, boot/AVB, Bitcoin/Lightning dependencies. Preserve historical signed records and current authorization.
2. Confirm supported implementations and vendor/module provenance. Prioritize transport confidentiality for long-lived sensitive data. Candidate TLS uses standardized hybrid negotiation, authenticated peer identities, no silent downgrade, and explicit per-peer compatibility. Require negative tests for unsupported/stripped hybrid group, certificate mismatch, changed key, replay, revocation, expiry, resource exhaustion and transport interruption.
3. Signature agility: define versioned canonical signed envelopes with domain separation, algorithm/key identifiers, strict lengths, distinct approval scopes and owner-approved transition. ML-DSA and classical signatures may be required together under a reviewed policy; never implement custom crypto or accept either signature as an unreviewed downgrade. Benchmark 3309-byte ML-DSA-65 signatures against existing 8192-byte body/4096-byte header limits and journal capacity; do not blindly raise caps. Keep original signatures verifiable.
4. Native F110 and ACT integration tests with real independently owned endpoints; measure negotiated group, latency, memory/storage, thermal and failure/recovery behavior; distinguish local fixture from actual physical peer acceptance. Signed human approval and exact finished-work receipt required before promotion.
5. Firmware/APK roots of trust: separately assess Android platform, hardware/OEM bootloader and signing support, rollback compatibility, and vendor migration pathway. Do not claim a userspace crypto provider upgrades AVB or hardware roots. No experimental flash or signing-key substitution.
6. AHAVA/Bitcoin: inventory classical exposure and consensus support; keep accounting, payment and authorization distinct; preserve existing ledger. No automatic transaction or unilateral consensus change. Only separately approved owner-controlled custody actions.

Status: primitive and loopback compatibility verified on F110; production PQ transport and signature migration remain separate implementation and acceptance gates. No ACT physical device or Motorola PQC test is claimed.
