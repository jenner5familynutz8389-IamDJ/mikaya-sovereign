# Owner-run interoperability example acceptance

2026-12-03. Source revision: `63a731ced074af84e7738a5c17ab2aa5e0b6bd89`.

An owner-supplied native Android/Termux transcript reports nine matching file checksums, two passing regression tests, eight passing deterministic interoperability checks, and successful TLS 1.3 mutual authentication with the configured X25519MLKEM768 group. The wrong-client, wrong-server, classical-only and missing-client-certificate cases were rejected. A separate native readback matched all nine installed files and the two published fixture receipts. The owner transcript was not independently witnessed or cryptographically countersigned; the independent readback did not rerun the fixtures.

Scope: disposable local examples only. No external peer admission, production transport change, hardware attestation, payment authorization, or security certification. No private endpoints, keys, identity identifiers, system paths or personal telemetry are included. Reproduction commands remain in [README.md](README.md).
