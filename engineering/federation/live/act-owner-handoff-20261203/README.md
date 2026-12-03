# MIKAYA-SOVEREIGN × ACT-Omega — independent operator onboarding

**2026-12-03 — public collaboration handoff.** MIKAYA coordinates scoped federation work; ACT independently supplies and governs its own compute backend. Neither owner transfers control of their architecture, credentials, data, IP, ledger or devices. No new economic agreement, live ACT enrollment or hardware attestation is implied. The actual MIKAYA Spark v2 owner-run continuation has been verified locally; its Spark-only human key is not federation admission authority.

## 1. Prepare your own native environment

Use a reviewed checkout of this repository. Run from its root on a POSIX Linux or Android/Termux host with Node.js 22+ and OpenSSL 3 with Ed25519 support. Windows operators should use an independently qualified Linux/WSL environment; native Windows behavior is not tested here. Run the focused onboarding and existing admission tests:

```sh
node --test engineering/federation/live/act-owner-handoff-20261203/test_act_onboard.cjs
node --test engineering/federation/live/tests/test_mesh_invite.cjs engineering/federation/live/tests/test_owner_authorization.cjs engineering/federation/live/tests/test_act_backend_compat.cjs
```

Create a **new private directory outside Git**, only once:

```sh
umask 077
ACT_TOOL="$PWD/engineering/federation/live/act-owner-handoff-20261203/act-onboard.cjs"
ACT_SETUP="$HOME/act-mikaya-review"
node "$ACT_TOOL" prepare "$ACT_SETUP"
```

Edit `$ACT_SETUP/operator.json` locally with your own pseudonymous node label, absolute node-state directory, actual platform and independently reviewed build SHA-256, independently confirmed MIKAYA federation key fingerprint, agreed route type, HTTPS origin and expected TLS certificate SHA-256. Null fields are deliberate placeholders. Keep `route.enabled:false`. No password, access token, private key or real network address belongs in a public issue or repository. A canonical HTTPS origin excludes credentials, paths, query, fragment and redundant default port :443. The checker validates structure, **not reachability, TLS certificate identity, hardware or permissions**.

```sh
node "$ACT_TOOL" check "$ACT_SETUP"
```

Exit 0 = review fields complete; exit 3 = fields missing; exit 2 = refused. Do not publish the filled configuration.

## 2. Human approval of exact local review intent

Review your local configuration. Reuse a separately reviewed human signing key when authorized for this purpose, or explicitly enroll a new encrypted Ed25519 review-only key. The key is distinct from the application node key. The following commands create a **new** key only; keep it outside the handoff directory and Git. Choose your own passphrase at OpenSSL's hidden prompt.

```sh
(
set -eu
umask 077
KEYDIR="$HOME/act-mikaya-human-key"
mkdir -m 700 "$KEYDIR"
openssl genpkey -algorithm ED25519 -aes-256-cbc -out "$KEYDIR/owner-key.pem"
openssl pkey -in "$KEYDIR/owner-key.pem" -pubout -out "$ACT_SETUP/human-public.pem"
node "$ACT_TOOL" intent "$ACT_SETUP"
cat "$ACT_SETUP/intent.json"
printf 'Type APPROVE to sign this review intent: '
read -r answer
test "$answer" = APPROVE
test ! -e "$ACT_SETUP/intent.sig"
openssl pkeyutl -sign -rawin -inkey "$KEYDIR/owner-key.pem" -in "$ACT_SETUP/intent.json" -out "$ACT_SETUP/intent.sig"
sha256sum "$ACT_SETUP/human-public.pem"
)
```

Confirm the human public PEM SHA-256 via an independently trusted enrollment channel. On your own machine, substitute that confirmed fingerprint for the placeholder:

```sh
node "$ACT_TOOL" verify-intent "$ACT_SETUP" REPLACE_WITH_CONFIRMED_HUMAN_PUBLIC_PEM_SHA256
```

The signed intent binds the canonical local configuration digest, action, role, nonce and timestamp; its verifier refuses changed fields, wrong keys and intents older than 24 hours. This is evidence of local review consent, not independent identity proof, a transferable grant or automatic peer enrollment. Keep your private key encrypted and local. Share a sanitized signed review intent and public key only through the agreed channel; it does not include the configuration itself. A verifier must check the digest against agreed private configuration, rather than treating a detached signature as route authorization.

## 3. ACT-owned application node and reciprocal invitation

Run in your reviewed checkout. Set your own new node directory and node label; use the same values as in your local review configuration. For an already enrolled ACT node use its reviewed existing state rather than rerunning init.

```sh
LIVE="$PWD/engineering/federation/live"
ACT_NODE="$HOME/act-omega-mesh-node"
ACT_NODE_ID="REPLACE_WITH_ACT_NODE_LABEL"
node "$LIVE/federation-node.cjs" init "$ACT_NODE" ACT-OMEGA "$ACT_NODE_ID"
node "$LIVE/federation-node.cjs" health "$ACT_NODE"
```

MIKAYA generates a fresh signed invite in its existing local federation node, not in Spark. ACT independently verifies MIKAYA's application public-key fingerprint out of band. MIKAYA and ACT coordinate the short-lived exchange privately:

```sh
# MIKAYA operator, in reviewed source with existing local MIKAYA_STATE:
node "$LIVE/mesh-invite.cjs" invite "$MIKAYA_STATE" ACT-OMEGA > mikaya-invite.json
# ACT operator, with independently confirmed MIKAYA_FP and fresh invite:
node "$LIVE/mesh-invite.cjs" verify-invite mikaya-invite.json "$MIKAYA_FP"
node "$LIVE/mesh-invite.cjs" reply "$ACT_NODE" mikaya-invite.json "$MIKAYA_FP" > act-reply.json
# MIKAYA operator, independently confirmed ACT_FP:
node "$LIVE/mesh-invite.cjs" verify-reply mikaya-invite.json act-reply.json "$MIKAYA_FP" "$ACT_FP"
```

Transfer only invitation/reply and approved public evidence privately. This exchange returns enrolled:false. Application fingerprints follow the existing canonical PEM-SPKI convention. Do not substitute the Spark human key, a TLS certificate pin or a raw DER fingerprint.

## 4. Secure transport and activation

The existing [ACT admission handoff](../ACT_HANDOFF_CURRENT_20261115.md), [direct TLS transport](../../interop/DIRECT_TRANSPORT.md), [backend compatibility contract](../ACT_BACKEND_COMPATIBILITY.md) and [collaboration operations](../../collaboration/OPERATIONS.md) remain authoritative. Keep them intact. The first external job must pass the existing ACT broker, not the owned-phone direct transport as an admission shortcut.

- MIKAYA and ACT each independently authorize a restricted per-node route (such as a Tailscale device share). Current mobile-network use is a transport choice, not a reason to remove Wi-Fi, overlay or future failover. No subnet/exit-node sharing, debugging, arbitrary shells or public listener changes.
- Verify the endpoint hostname and TLS chain; independently verify the expected certificate pin and application identity. A filled placeholder is not a measured peer connection. Require authenticated current route/grant checks before any use.
- Independent hardware reviewer validates actual challenge-bound manufacturer evidence and revocation; MIKAYA owner explicitly approves the existing separate short-lived capability grant. Existing `owner-authorization.cjs` and broker validate their separate signatures and exact scope. Do not fake reports, reuse expired grants, weaken the existing route policy or transfer a signing secret.
- Initial authorized work is bounded `compute.dot.v1` or `compute.sha256.v1`, with signed job/result and independently recomputed receipt. Inspect the existing gate's rejection of replay, expired permission, altered source, wrong key and revocation. Review admission and payment authority remain independent; no wallet or settlement authorization.
- Automated recovery must watch only approved destinations, honor revocation and expiry, use bounded retry/backoff, reconcile ambiguous jobs before resubmission, and never automatically expand scope or bypass security. This handoff does not implement or enable a new network supervisor.

## 5. Actual acceptance and privacy

Keep separate records: source fixture, native installation, human approval, live handshake, independent review/grant, actual result, negative tests and finished-work countersignature. Each operator signs the exact completed receipt bytes locally after verifying scope and outcome. For example, `openssl pkeyutl -sign -rawin -inkey "$KEYDIR/owner-key.pem" -in ACTUAL_REVIEWED_RECEIPT.json -out ACTUAL_REVIEWED_RECEIPT.sig`; verify with the independently pinned public key before accepting it. Do not sign fabricated or unverified outcomes.

Public evidence should report only reviewable source, algorithm versions, test counts, scoped status and approved digest references. Do not publish private endpoint, machine-state directories, access tokens, raw telemetry, identity identifiers, keys, credentials or signed private configurations. A human name may be included only by choice. The local fingerprint and public key can still be linkable identifiers; exchange them privately unless the operator specifically approves publication.

Seven focused native F110 tests passed (isolated fixtures, including real disposable Ed25519 signing and negative cases); source SHA-256 df36ee56c4043884e2a7909d09e62605d30f4672f6041ae433f456331f8f4792, test SHA-256 2823737eb51fe26e968c10c342cceb68941120a03225d2b00dd2be89ada009cd. These tests do not establish ACT hardware or live reachability. No real external credential, route or grant is supplied. See [PQC migration qualification](PQC_MIGRATION.md).
