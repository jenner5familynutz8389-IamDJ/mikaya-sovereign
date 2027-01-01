# MIKAYA transition checklist — v2027.001

The five remaining transition blocks are organized under one parent architecture. Independent work may proceed where dependencies permit. Checklists state acceptance criteria, not a claim that each item has been achieved.

## 1. Mem — successor kernel

- [x] Predecessor Full LTO build and engineering artifacts recorded within their accepted scope.
- [x] Successor source staging and configuration continuity recorded.
- [ ] Complete the successor kernel's required full link on an adequately provisioned, authorized build environment.
- [ ] Produce the exact compatible kernel and dependent modules, verify ABI and applicable hardening, record binary hashes and provenance.
- [ ] Sign release artifacts under the correct owner-controlled and platform-supported authority where applicable. Record actual signature verification separately from source validation.

## 2. Kaf / first Aleph — boot ownership

- [x] Independent application-level owner identity and update-key evidence retained.
- [ ] Establish a documented platform-supported firmware signing/verification path for the target hardware.
- [ ] Confirm the supported boot policy, key provenance, target identity and rollback requirements before a non-production qualification.
- [ ] Obtain the actual device-trust evidence for the intended configuration. A currently locked stock device and an owner application key do not establish acceptance of a successor firmware key.
- [ ] Preserve a supported restoration route; do not modify a working device to manufacture trust evidence.

## 3. Mem / first Yod / Kaf — firmware cohort

- [ ] Bind exact successor kernel, boot, vendor boot, product metadata, verified boot metadata, recovery and rollback artifacts into one target-specific manifest.
- [ ] Independently verify matching release and interface requirements, package integrity, applicable signatures and installation/recovery compatibility.
- [ ] Complete authorized non-production qualification and establish the supported rollback path.
- [ ] Verify actual native boot of the exact release and operational acceptance before promoting the firmware.

## 4. Both Yods — continuous device communication

- [x] Native components and historical authenticated telemetry qualification retained.
- [ ] Resolve current sensor transport continuity and actual resource-policy dependencies without wiping user data or inventing OEM measurements.
- [ ] Confirm current storage, absolute reserve, freshness, thermal and workload scope under the corrected implementation.
- [ ] Complete a 24-hour continuous observation window with authenticated telemetry, measured interruptions and recovery, and explicit gaps. A test or isolated sample is not this acceptance.
- [ ] Record bounded capture and autonomous restart/reconnect readbacks independently.

## 5. Kaf / final Aleph — integrated global deployment

- [ ] Qualify the live backend, authorized peer authentication and independently installable client packages.
- [ ] Establish working external service routes, scoped permissions, revocation and recovery on two separately authorized external nodes; document successful end-to-end native operation.
- [ ] Confirm the real signed installer and release manifest before publishing those artifacts, including signatures, compatible targets, provenance and verified rollback instructions.
- [ ] Bind the actual installed release, live operational evidence and all declared required scopes to one owner identity, target and manifest. Independently witness and verify the final Aleph seal.

No source milestone erases earlier acceptance. No unpublished credentials, private endpoints or restricted firmware are disclosed here. Missing or inapplicable evidence must not be represented as completed operational work.

[Return to the versioned transition](MIKAYA_TURNKEY_ARCHITECTURE_v2027.001.md).
