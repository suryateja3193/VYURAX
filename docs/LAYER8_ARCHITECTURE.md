# VYURAX Layer 8 Critical Asset Protection Architecture

## 1. Scope and accepted starting point

Phase 6 Major Steps 70–84 allocate 15 major steps and 30 logical substeps to Critical Asset Protection. The inherited engineering baseline is Major Step 69, commit e2c39455a16aca530e1c8984fd8af914f3d1c365, 42,437 passing tests, 491 tracked files, and 882 protected evidence fingerprints. Layer 7 controlled runtime acceptance is inherited, not a claim of operational protection. The reported 390 px browser test actually used 450 px; exact 390 px responsiveness remains unverified.

Layer 8 protects references to essential services, critical information, control systems, trust anchors and recovery infrastructure. The initial implementation is controlled, read-only reference engineering using synthetic metadata. It neither enumerates live assets nor handles actual credentials, data contents, cryptographic keys or production configuration. No operational authority is granted.

## 2. Component topology and separation

The four logical Layer 8 components are L8-PRIMARY-ACTIVE, L8-PRIMARY-STANDBY, L8-SECONDARY-ACTIVE and L8-SECONDARY-STANDBY. These names identify original deployment positions, not necessarily current roles. Preserve clockwise Chakravyuham and anticlockwise Chakrashakata coordination, same-layer and same-formation replacement, independent identities, durable generation checks, trusted standby validation, shared operation ownership and authenticated interformation event exchange. Layer 8 cannot bypass the protection policies or ownership contracts of Layers 1–7. Component reports do not establish real asset protection.

## 3. Reference contracts and inventory

Use immutable typed references with bounded opaque issuer and asset identifiers, strict integer revision counters, exact enum types, UTC timestamps, and bounded dependency sets. A supplied digest is a reference, not authenticated integrity. Recovery time and data loss objectives are declared limits, not achieved recovery guarantees. Unknown metadata remains unknown. Distinguish duplicate identical reports from conflicting reports; use the highest revision without falling back to obsolete reports. Reject timestamp regression, future or stale evidence, and retired-identity reactivation. Current means only a consistent fresh active reference. Dependency edges are not proof of availability or a complete dependency graph; later dependency analysis must handle unknown, missing and cyclic relationships explicitly. Do not infer trust or authorize access from inventory results.

## 4. Protection, recovery and monitoring boundaries

Later steps will implement scoped advisory access and integrity references, dependency and continuity assessment, backup and recovery objective references, bounded telemetry and threat classification. No real backup, restoration, destructive action, isolation, reconfiguration, credential change, access grant, recovery, rotation, remediation or trust restoration is authorized. Require human review, independent threat reassessment, preserved policies and verified shared ownership references for ASLFR, CADR and ACRR. Reuse actual inherited database readers in read-only transactions; do not create a competing ownership mechanism. Fail closed when a required contract or evidence is absent, stale or conflicting. Authentication of metadata, operational readiness and compliance require separate evidence and authorization.

Monitoring will extend the authenticated read-only API and dashboard using allowlisted summaries, explicit unavailable/unknown states, bounded payloads, no raw sensitive material, and protected-display clearing upon authentication failure. Runtime acceptance requires isolated loopback operation, synthetic database, actual browser rendering, measured viewport dimensions, refresh, invalid-key clearing and restart persistence; retain any limitations. No production readiness claim follows from test success.

## 5. Detailed engineering allocation

The following detailed names refine the existing 70–84 allocation without changing its count. Steps 85–90 remain reserved for final cross-layer integration and acceptance.

| Major step | Engineering scope | Acceptance target |
|---:|---|---|
| 70 | Layer 8 initialization and architectural specification | Inherited baseline and reference boundaries |
| 71 | Critical asset security domain models | Immutable bounded typed metadata |
| 72 | Critical asset inventory and lifecycle management | Revision-aware advisory resolution |
| 73 | Critical asset access and protection policy references | Scoped advisory policy assessment |
| 74 | Asset integrity and configuration references | Reported baseline comparison |
| 75 | Dependency and trust-boundary assessment | Bounded graph and unknown-state handling |
| 76 | Continuity and recovery objective references | Declared recovery constraints |
| 77 | Backup and restoration readiness references | Advisory evidence checks without restoration |
| 78 | Critical asset telemetry and security-event processing | Bounded typed reference events |
| 79 | Critical asset threat classification | Independent advisory threat assessment |
| 80 | Layer 8 ASLFR integration | Read-only recovery reference validation |
| 81 | Layer 8 CADR integration | Read-only policy-preserving rotation assessment |
| 82 | Layer 8 ACRR integration | Read-only remediation reference validation |
| 83 | Monitoring API, dashboard and end-to-end regression | Authenticated advisory reporting |
| 84 | Final runtime acceptance, documentation and Layer 8 closure | Isolated browser and persistence verification |

## 6. Engineering and storage gates

Every major step requires verified previous closure and fingerprints, isolated candidate work, targeted tests where applicable, complete candidate and installed regressions preserving prior test identities, security review, mandatory controlled cleanup, and a separate Git commit, push and verified remote synchronization. Each step uses gates A–F and two logical substeps in one command. Stop on failure and preserve historical and failed evidence. Do not rerun accepted steps or overwrite acceptance records. Check storage at each gate; require 10 GiB actual available project/test filesystem space and 64 MiB temporary filesystem space, with 70 percent routine cleanup threshold. Remove only verified disposable fixtures. Preserve source, tests, runtime databases, credentials, evidence, screenshots, unique logs and necessary backups. Phase 7 and expanded operational scope require separate authorization.

**END OF LAYER 8 ARCHITECTURE**
