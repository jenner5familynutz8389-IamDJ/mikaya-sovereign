# MIKAYA turnkey architecture and release transition

**Firmware + software + kernel, one sealed resonance**

Owner-defined architecture, January 1, 2027. MIKAYA-SOVEREIGN is one independent engineering program. Its components, firmware, software, services and release evidence are coordinated through a shared architecture rather than presented as separately completed products.

## מ → י → כ → א → י → א

The letter meanings below are the owner's pictographic design convention, not a claim of historical linguistic or cryptographic meaning.

| Stage | Principle | Concrete engineering responsibility |
| --- | --- | --- |
| **Mem (M), מ** | Deep waters; the living foundation | Kernel and hardware interfaces; memory, processes, storage, networking and resource budgets. Preserve the foundation while supporting compatible successors. |
| **Yod (I), י** | The working hand | Firmware interfaces, sensors, low-level agents, monitoring and authorized device operations. Small, purposeful initialization and continuous work. |
| **Kaf (K), כ** | The open palm | Explicit permissions, capabilities, consent, policy, and least-privilege boundaries. Protect sensitive resources and allow only authorized actions. |
| **Aleph (A), א** | Silent strength; original root identity | Owner identity and cryptographic root of trust. Confirm the pre-established root and preserve identity continuity across authenticated key successors. |
| **Yod (Y), י** | The returning hand | Recovery, reinforcement, re-verification, reconnect and maintenance. Critical actions have an independent returning witness. |
| **Aleph (A), א** | Sealing strength; final authority | Verify that the actual target release is bound to the same root, that the required operational evidence is present, and that its state can be authenticated and recovered. |

> Waters that work through an open palm under silent strength, and return again under the same strength.

## Logical activation order

```
MEM          ─ Living kernel foundation wakes
    ↓
YOD FIRST    ─ Active firmware and agents initialize
    ↓
KAF          ─ Required capabilities are evaluated and allowed
    ↓
ALEPH FIRST  ─ Original root identity is confirmed
    ↓
YOD SECOND   ─ Returning work, repair and independent witness
    ↓
ALEPH FINAL  ─ Actual target release and operational state are sealed
```

Hardware secure-boot authentication must precede execution of the relevant firmware and kernel. This logical order does not defer or circumvent those checks. First Yod cannot exercise ungranted privileges; Kaf applies across all stages. The first Aleph confirms the pre-established owner identity rather than creating another root. The final Aleph does not manufacture hardware trust or substitute an application key for a platform signing authority.

## Governing design rules

- **Additive-only:** preserve original logic, independently accepted evidence, previous revisions and verified rollback. A corrected successor can replace obsolete or vulnerable active code without erasing history.
- **Flow over rigidity:** distinguish small bounded operations, sustained workloads and firmware assembly by actual resource requirements. Never replace live measurements with assumed values.
- **Dual witness:** independent evidence confirms critical actions; duplicate assertions do not substitute for independent verification.
- **Silent strength at both ends:** retain the same root identity and authenticated successor chain.
- **The palm decides:** no forced privilege escalation or unauthorized external override.
- **One system:** existing component acceptances retain their scopes. An unresolved optional component cannot invalidate an independently accepted function, nor can it be silently marked complete.

## Transition from application control to independently bootable firmware

The current transition preserves the functioning stock installation and already accepted user-space components. Existing source and evidence are retained through the successor build. The project is structured under its six-stage architecture across 21 existing workstreams.

| Phase | Required operations | Acceptance evidence |
| --- | --- | --- |
| 1 — Stabilize existing operation | Resolve actual sensor continuity, resource admission and storage dependencies; retain the installed identity and signed telemetry system. Document the live baseline. | Current authenticated observations, service continuity, restart and reconnect readback, with separately measured resource conditions. |
| 2 — Portable and public-facing higher layers | Document the governing architecture; qualify independently installable peer connectivity, portal and signed telemetry. Make approved public source and release evidence discoverable. | Versioned installation artifact, authenticated peer protocol, local and external operational readbacks, recovery, scoped approval and a public release manifest that excludes private material. |
| 3 — Device-trusted firmware | Complete the successor kernel link; assemble matching boot, vendor boot, product metadata, trust metadata, recovery and supported rollback artifacts. Establish a documented platform-supported trust path under the owner's authority. | Exact compatible binary and package provenance, authorized signing path, supported platform acceptance, non-production qualification, actual native boot and rollback evidence. |
| 4 — Integrated final seal | Tie installed components and the firmware to a single target-specific release and independently authenticated evidence set. | Same-root identity, exact manifest and target binding, verified operation, recovery and explicit owner release acceptance. |

These are engineering workstreams, not estimated release dates or promises that an unavailable platform signing authority can be bypassed.

## Release evidence structure

For each scope, publish a versioned, reviewed record where appropriate:

1. Source revision and dependency provenance.
2. Artifact identifiers, compatible target and actual verification method.
3. Scope of authorization, including device and peer permissions.
4. Observed installation/operation result, distinguished from build and fixture results.
5. Recovery and rollback evidence.
6. Final release identity and manifest binding when independently verified.

The current status register remains the [project README](../README.md). Its component milestones do not establish production installation of successor firmware, external deployment, financial settlement or a final turnkey release. The owner-led transition may proceed in parallel where dependencies permit, preserving each verified result without misrepresenting what has not yet been demonstrated.

## Public and private scope

This document is the approved public architecture and interface-level transition description. Private implementation details, account data, signing material, partner credentials, telemetry, device-specific restricted materials and unpublished evidence remain private. Public availability of source does not itself authorize device access, participant enrollment, third-party data capture or financial operations.

A completed source build is an engineering milestone. A completed hardware-backed release is a distinct, evidence-supported outcome.

## Versioned transition documents — v2027.001

The [versioned architecture entry](MIKAYA_TURNKEY_ARCHITECTURE_v2027.001.md) links this canonical design to the [transition checklist](MIKAYA_TRANSITION_CHECKLIST_v2027.001.md), [immediate stabilization operations](MIKAYA_IMMEDIATE_STABILIZATION_v2027.001.md), [public release notes](MIKAYA_PUBLIC_RELEASE_NOTES_v2027.001.md), and [Amendment 44 mapping](MIKAYA_AMENDMENT44_MAPPING_v2027.001.md).
