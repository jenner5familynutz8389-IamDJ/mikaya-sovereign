# Owner-local mobile evidence and verified AHAVA resume

> **Mobile-edge continuity — 2026-11-28:** Device firmware and boot-slot selection are owner-local operations, independent of federation identities, transport, and grants. No slot is mandated by the collaboration interface. After an owner-managed update, require fresh runtime observations and independently validated evidence before resuming a previously approved scope. Historical captures, source builds, and software signatures alone do not establish current reachability, hardware attestation, peer admission, settlement, or firmware acceptance. Existing privacy boundaries and separate per-direction authorization remain unchanged. No private firmware, raw telemetry, credentials, or full ledgers belong in the public interface.


**F110 and Motorola normal-mode observations now have verified signed gateway captures; ACT admission remains HOLD.** Motorola's separate initial observation is also captured. All three proofs exercised runtime source `78a363fd516634cd12331810dbde6a938b157e1b`. See [`NATIVE_ACCEPTANCE_20261118.md`](NATIVE_ACCEPTANCE_20261118.md) for exact proof files, capture times, preservation checks and acceptance limits. These are owner-signed local observations, not TEE/OEM hardware attestation or bilateral ACT acceptance. This update builds on the existing MIKAYA node, signed ledger, verifier, thermal policy and AHAVA transport; publishing or copying source does not activate it.

## What changed

| Path | Behavior |
| --- | --- |
| `../live/federation-node.cjs` | Direct compute acceptance rechecks the current peer pin/capabilities and refuses ACT identities. ACT requests must use the existing broker v2 review/grant path. Ordinary CLI SIGTERM/SIGINT now closes its listener and releases only its own lease. |
| `../live/federation-broker.cjs` | Revalidates current owner policy, upstream capability, independent review and owner-grant lifetime immediately before forwarding. |
| `../../../ahava/core.js` and `sync.js` | A resumed pull reuses authenticated cached ciphertext, fetches missing chunks, then performs the original full-object verification. Importing the synchronizer is inert. |
| `local-evidence-gateway.cjs` | Adds an owner-signed, replay-resistant read interface on IPv4 loopback port **4188**. The optional combined launcher runs it with the existing node in the same process and under the same lease/admission budget. |
| `native-mtg.cjs` | Optionally selects an existing native MTG wrapper and policy through exact private paths and SHA-256 pins, retaining the original thermal observations and cooldown. |
| `motorola-observation-producer.cjs` | Adds a separate fixed Motorola observation profile using its existing owner identity and a new, explicitly initialized signed ledger. The original F110 producer and vendor sources remain unchanged. |
| `observe-and-read.cjs` | Performs one bounded, thermally admitted native observation followed by an authenticated gateway read tied to that same source. It never initializes or repairs state. |

Existing 64 KiB AHAVA chunks remain in AHAVA's own protocol. The signed federation and mobile read interface retain the **8,192-byte request budget**. No AHAVA mesh token, private key, device ledger or settlement authority is shared with ACT. Push still uses its existing protocol; the bandwidth improvement applies to resumed **pulls**.

## Existing evidence, retained in place

The existing [`device_observation_producer.cjs`](../../../integrations/security-tollbooth/verified-events/device_observation_producer.cjs) obtains its fixed native F110 observations and appends a digest through the established signer. This change does not widen its probes or claim that its F110-specific profile runs on Motorola. The gateway can verify an existing independently signed ledger for either owned node; it does not create observations.

The existing [`ledger_event_collector.cjs`](../../../integrations/security-tollbooth/verified-events/ledger_event_collector.cjs) still performs bounded snapshots, pinned-verifier execution, signature verification, source freshness and persistent checkpoint rollback checks. Its vendored sources and pins are unchanged. The gateway calls `collect` without initialization. Missing state, a busy collector, invalid signatures, stale evidence or rollback produce HOLD.

### Separate Motorola observations

The new [`motorola-observation-producer.cjs`](motorola-observation-producer.cjs) requires the existing `MOTOROLA` owner and Android/API34/aarch64 node metadata. Its three bounded native reads require model `moto g power 5G - 2023`, board platform `mt6855` and Android release `14`. It signs only a digest of the local receipt through the existing pinned ledger API; the private key stays on the phone. These userspace observations do not attest hardware.

Its private configuration uses schema `mikaya.motorola-observation-config.v1` and exactly `node_dir`, `ledger_dir`, `receipt_dir` and `expected_fingerprint`. The three directories must be disjoint. A first run with `--config /ABSOLUTE/PRIVATE/motorola-observation.json --initialize-new` requires both ledger and receipt destinations to be absent; normal `--config` operation never bootstraps missing state. Initialize the collector separately only for that new source and a new private checkpoint destination. Preserve the original Motorola journal and event history; do not relabel them or replace the owner identity.

Run production through the existing owner-selected MTG supervision. The producer has no independent thermal controller and does not install a periodic job. Existing locks, damaged records, partial initialization and orphan receipts remain evidence for deliberate recovery. The F110 producer, its vendor hashes and existing ledger/checkpoint remain in place; a Motorola first initialization is not an F110 upgrade or reset procedure.

Reads leave the canonical ledger, keys, peer pins and owner policy unchanged. The collector may update its **existing private verification checkpoint** and create/remove bounded temporary verification snapshots. “Read-only” refers to the source observations and allowed operations, not to absence of all local filesystem activity.

The returned fields are counts, digests and timestamps. They describe signed local observations, not independent hardware attestation, proof that an observed assertion is true, model throughput, payments or completed ACT work. No private filesystem path, source payload, key or token is returned.

## Port, identity and request contract

- The listener accepts only explicit `127.0.0.1`; wildcard binding, listener overloads and reuse of a closed listener are refused.
- `GET /healthz` returns a process-instance challenge and the fixed ACT HOLD state. It is not hardware health or connection evidence.
- `GET /v1/mobile/evidence` requires an Ed25519 signature from **this device's existing owner identity**. A separately pinned peer, including the other owned phone, does not gain access to this owner-local interface.
- Requests bind method, exact path, owner fingerprint, random nonce, boot challenge and a 60-second time window in a separate signature domain. Used nonces are bounded; a new instance changes the challenge so a restart does not reset request authority.
- Responses bind the request nonce, owner, instance and body digest. The client rechecks the exact evidence schema, source age and fixed false authorization flags at receipt.
- Browser Origin headers, foreign Host headers, request bodies, query-string variants and all other routes are refused. No CORS, arbitrary URL proxy, command route, payment route or ACT telemetry ingestion is provided.
- Requests use the existing security tollbooth, writer lease, connection/body timeouts and one-request admission budget. The client has an absolute three-second deadline and an 8,192-byte response cap.
- Owner policy is reloaded on every request and around verification. The production default uses the native MTG policy: unknown/unsafe thermal status remains HOLD. Charging is not treated as a safe thermal observation.

## Selected standalone rollout and optional node integration

The verified native rollout uses **standalone `serve` on `127.0.0.1:4188`** on each phone. Both phones' compute supervisors and the F110 publisher remain deliberately down. Each evidence service runs through `sv once` with its default-down marker preserved; this does not enable automatic restart or cold-boot activation. The service acquires the existing owner node's lease and adds no compute listener or publisher.

The installed owner command is `mikaya-local-evidence`:

| Subcommand | Operation |
| --- | --- |
| `start` | Requests one run of the existing evidence service through `sv once`; preserves default-down. |
| `stop` | Stops that service through `sv down`; graceful shutdown releases only its own lease. |
| `status` | Reports supervisor state; a running listener alone does not prove fresh evidence. |
| `read` | Verifies existing evidence without producing a new observation. |
| `observe` | Performs one thermally admitted native observation and a signed read bound to it, using existing state. |

The exact source and hashes of the installed launcher and native proof reader are retained in [`operations/README.md`](operations/README.md). They document this installation and are not a general installer.

**Do not start a second process beside an active node using the same owner directory.** The existing writer lease prevents that. Do not clear a lock or initialize a replacement identity to force startup. A crash/SIGKILL still leaves HOLD for deliberate recovery.

The supplied [`local-gateway.example.json`](local-gateway.example.json) contains nonfunctional placeholders. Its `collectorConfigFile` must point to an already initialized, owner-private collector configuration for this exact fingerprint with `max_age_ms:60000`. Keep the gateway configuration mode0600 in a private directory.

After current owner state, source and native MTG prerequisites are verified, the selected commands are:

```sh
# Standalone evidence interface; retain the existing compute/publisher services down.
node engineering/federation/mobile-edge/local-evidence-gateway.cjs serve --config /ABSOLUTE/PRIVATE/mobile-gateway.json

# Run on that same phone. Its private key stays there; only the bounded result is printed.
node engineering/federation/mobile-edge/local-evidence-gateway.cjs read --config /ABSOLUTE/PRIVATE/mobile-gateway.json
```

For a deliberate future change requiring simultaneous federation service, `serve-with-node` uses `startOwnedRuntime` to cohost the original `fed.startServer` and evidence gateway under one process, lease and native admission budget. Both listeners bind loopback. Add `nodePort` matching the owner's actual selected compute port, distinct from 4188. That launcher must replace the existing node command rather than run beside it. It is not selected by this standalone rollout. Source publication changes no supervisor or live configuration.

### Pinned existing native MTG

The optional `nativeMtg` object requires `command`, `commandSha256`, `policyFile` and `policySha256`. Paths select preexisting owner-reviewed native files; each digest must match its exact current bytes. Files must be canonical, regular, single-link, owner-private and owned by the runtime UID; the wrapper must be executable. Confirm that the wrapper invokes the selected policy. The profile does not install or change either file and permits no injected command runner, clock or fabricated ALLOW setting. Omitting it retains the original default native paths.

The adapter validates the profile before lease acquisition and rechecks its source pins on every admission. A source failure produces HOLD and resets cooldown. The original gate still requires two actual severity 0/1 readings 10–20 seconds apart in the listener process; unknown/unsafe readings HOLD. The first safe request can therefore be refused until the second reading. Separate shell status calls do not seed the listener's sample history. Battery charging is not a substitute for these observations.

For Play Store Termux, the only additional allowed field is `termuxExecSha256`. It pins the existing fixed path `/data/data/com.termux/files/usr/lib/libtermux-exec.so`; configuration cannot choose another library or supply environment variables. The owner launcher must verify that library before starting Node and set `LD_PRELOAD` to exactly that path. The adapter requires that exact parent value and validates the library again before native execution. Its child environment contains only HOME, PREFIX, PATH, LANG and this pinned loader when explicitly selected. A changed library or parent value cancels permission and restarts cooldown.

This uses the existing execution support documented by [Play Termux](https://github.com/termux-play-store/termux-exec/blob/main/README.md). On the actual Motorola, removing it reproduced an `env`/Python permission failure; retaining it in both parent and child restored the real native thermal-status command. No package content or permission change is part of this adaptation. The F110's four-field profile remains supported.

## One bounded observation and signed read

An idle evidence source becomes stale after 60 seconds. Use the separate owner-local helper when a new observation is intended:

```sh
node engineering/federation/mobile-edge/observe-and-read.cjs \
  --gateway-config /ABSOLUTE/PRIVATE/mobile-gateway.json \
  --observation-config /ABSOLUTE/PRIVATE/existing-observation.json
```

Use the verified owner launcher on Play Termux so the pinned execution library is present before Node starts. The helper binds both configurations to the same current owner, source ledger and already initialized private checkpoint. It warms the signed gateway read, waits 10.8 seconds, requires two safe native readings, then invokes only the fixed device-specific producer once with an eight-second deadline. Its final authenticated response must match the source row, receipt and exact projection bytes.

`VERIFIED_LOCAL_OBSERVATION` means that bounded operation succeeded. HOLD preserves any producer receipt and observation that were already written; it does not retry, remove locks, reset a ledger, start a service or weaken freshness. This command appends an actual local observation. The gateway's ordinary `read` command remains a read of existing evidence. Neither command installs a periodic producer or grants ACT access, compute, transfer or payment authority.

## Charging, ADB and remote access

Each phone's `127.0.0.1` refers to that phone. This repository workspace's loopback is a different machine. Disconnecting a USB data link does not create wireless ADB or remote access.

Use an already paired Android wireless-debugging connection on a trusted network, or an owner-approved private remote channel. Android wireless debugging requires device-side pairing approval; see [Android's ADB documentation](https://developer.android.com/tools/adb#connect-to-a-device-over-wi-fi). Execute the owner-local read client on the phone through that authorized channel, retaining its local keys. Do not expose an ADB server, legacy TCP debugging port, application listener or mesh token to the public Internet. No ADB setting or forwarding rule is changed by this package.

Authorized Desktop Commander terminals reach both phones and were used for the controlled local rollout and signed captures. The observed ADB device lists remain empty; remote terminal access does not establish an ADB link or prove wireless-debugging continuity. Neither access mechanism establishes ACT admission.

## Measured transfer result and limits

The deterministic synthetic AHAVA fixture has 131,109 ciphertext bytes in three chunks. An interrupted first attempt retains one authenticated 65,536-byte chunk. The successful retry fetches 65,573 bytes in two chunks: **65,536 ciphertext bytes avoided on retry**. A complete valid cache requires zero chunk GETs and still verifies the complete object. These numbers exclude JSON/base64/header overhead.

Corrupt/unsafe cache files are preserved and rejected, not overwritten. Signer revocation, GCM authentication failure, altered cached bytes and a wrong full-object digest prevent acceptance. Valid partial chunks may remain as bounded resumable content; a manifest is not accepted before full verification.

This establishes lower repeated ciphertext traffic for the tested retry workload. The installed evidence runtime does not include or activate an AHAVA mesh upgrade. Phone-to-phone elapsed time, battery, temperature, CPU and real-link throughput have not been measured. No “zero-copy,” model-performance or ACT interoperability claim follows from the byte count.

## ACT reference and remaining bilateral requirements

See [`ACT_MOBILE_REFERENCE_20261118.md`](ACT_MOBILE_REFERENCE_20261118.md) for pinned current Android/gateway sources and the differences from the earlier handoff. Source-compatible data formats do not grant access. In particular, ACT's unsigned telemetry GET/query format is not a signed MIKAYA request, and source-defined ports are not independently verified running services.

Actual bilateral operation still requires ACT's independently verified public key and signed reply, independent hardware-review evidence, an agreed protocol, an owner-approved private encrypted route, a fresh scoped grant and signed deterministic results under that grant. The owner-local evidence port does not satisfy or replace these requirements. Live admission and payments require separate explicit authorization.

## Verification

```sh
node --test engineering/federation/live/tests/*.cjs
node --test engineering/federation/live/evidence-brief/tests/*.cjs
node --test engineering/federation/mobile-edge/tests/*.cjs tests/test_ahava_resume.cjs
```

Tests use synthetic identities/state, ephemeral loopback listeners and mocked AHAVA network responses. Native MTG adapter fixtures exercise wrapper execution and cooldown with synthetic status; they are separate from physical-device acceptance. No ACT code, APK or runtime endpoint is executed. [`VERIFICATION_20261118.md`](VERIFICATION_20261118.md) records **209 passing source tests**. [`NATIVE_ACCEPTANCE_20261118.md`](NATIVE_ACCEPTANCE_20261118.md) records the actual signed device captures and the command for independently verifying their public-key signatures at the recorded capture times. An old capture does not establish current freshness; an idle listener may also HOLD until its native thermal gate has two fresh safe samples.
