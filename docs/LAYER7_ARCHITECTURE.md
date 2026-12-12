# VYURAX Layer 7 Privileged Infrastructure Architecture

## 1. Accepted starting point and scope

Phase 6 Major Steps 55–69 cover Privileged Infrastructure (15 major steps, 30 logical substeps). Layer 6 was accepted at Step 54 with 41,923 passing tests, 463 tracked project files and 692 protected evidence fingerprints. Its controlled runtime acceptance is inherited, not a demonstration of live Layer 7 protection. The user has authorized continuation in three-major-step batches. The historical Layer 6 pause and closure record remain unchanged.

Layer 7 is controlled laboratory reference engineering only. It evaluates supplied, synthetic infrastructure metadata and independently scoped reference assessments. It must not collect production host or management-plane data, access real privileged credentials, initiate administrative sessions, execute administrative commands, change infrastructure configuration, grant privileges, or automatically recover, rotate, remediate or restore trust. No production readiness or compliance claim is made. Human review is required for every advisory assessment.

## 2. Formation topology and isolation

The four canonical component identifiers are L7-PRIMARY-ACTIVE, L7-PRIMARY-STANDBY, L7-SECONDARY-ACTIVE and L7-SECONDARY-STANDBY. The Chakravyuham primary and Chakrashakata secondary formations remain independently coordinated. Actual role and generation references must be read from the inherited registry; nominal identity suffixes do not prove current roles. ASLFR, CADR and ACRR must reuse inherited same-layer and same-formation ownership, generation and reconciliation protections. All Layer 7 assessments are read-only and do not operate those engines. No automatic failover, strategy mutation, remediation journal write or fencing action is permitted.

## 3. Metadata contracts and inventory

Use issuer-scoped opaque asset identity and exact positive integer revisions bounded to signed 64-bit range. Asset kind, criticality and lifecycle are independent closed enumerations. Unknown classification is not a safe or authorized classification. Current records are immutable frozen slot dataclasses with detached nested references, exact types, canonical UTC timestamps and lowercase 64-character SHA-256 digest references. No raw configurations, network locations, private addresses, personal identifiers, credentials, command arguments or secret material are collected. Opaque references themselves are not proof of anonymization; callers must supply synthetic non-sensitive identifiers.

Inventory snapshots contain at most 4,096 assets and have deterministic ordering by issuer and asset identity. Duplicate asset identities, even with different revisions, are rejected. Resolve only exact inventory and asset revisions, active lifecycle, known kind and criticality, and fresh observations. Freshness requires a nonnegative age strictly below 300 seconds. Snapshot refresh does not refresh an unchanged asset. Future and stale references are not eligible for review. Unknown, inactive, discovered and retired assets cannot produce an eligible result. No discovery or durable inventory storage is introduced in Step 57.

Inventory transitions are explicit, complete, immutable snapshots with consecutive inventory revisions. Changed asset metadata requires the next asset revision and nondecreasing observation time not preceding the previous inventory snapshot. Preserve historical identities; new identities begin at revision 1 with discovered or unknown lifecycle. Discovered assets may transition to any lifecycle; active, inactive and unknown assets cannot return to discovered. Retirement is terminal and retired classification cannot change. No asset removal or destructive action is performed. These rules concern reference consistency, not authorization or authenticated provenance.

## 4. Privileged identity, administration and sessions

Account references are distinct from asset and boundary identities and are tied to an exact asset scope. Administrative requests explicitly bind account, management boundary, action and purpose. Identity, authorization, workload and application references are independently typed, scoped and time-checked; one cannot substitute for another. Later steps must independently validate identity lifecycle and exact revision, rather than infer privilege from a name. Administrative actions are closed metadata categories, never executable text. Advisory policy evaluation must implement deny precedence, default denial, explicit scope, purpose, action, account, independent context and policy revision matching. Unknown and unavailable inputs must not yield reviewable authorization.

Session reports are scoped to the complete administrative request, with independent session identity and revision, state, opening, observation and expiry timestamps. Reported open state is not permission or authenticated session activity. Later assessment must reject expired, revoked, stale, future or conflicting session references. Configuration comparison uses exact asset and configuration identity/revision, digest and declared baseline only. Reported digest equality is not cryptographic attestation or live integrity verification. Management-plane boundaries and trust-context checks remain independent of claimed privilege.

## 5. Security events and defensive integration

Privileged operation observations bind the complete request, opaque event and source identifiers, occurrence and observation timestamps, and a synthetic evidence digest. Later event processing must bound batch size and evidence bytes, reject conflicting duplicate identities, deduplicate exact batch-local duplicates, validate exact scope and recompute the supplied metadata/evidence digest. No raw administrative traffic or commands are collected. Threat classification must recompute applicable policy, session, boundary and integrity assessments and distinguish advisory indicators, no recognized indicators, unknown, unavailable and rejected evidence. No absence of indicators proves safety. Durable deduplication and evidence authenticity are not implied.

ASLFR reference review must require fresh independent active and standby health/fencing references, exact component generations, same-layer and same-formation pairing, independently reclassified event evidence and inherited read-only ownership validation. CADR must additionally verify current and proposed strategy references, consecutive revision, policy preservation, health and bounded reported attempt history. ACRR must use the inherited validated remediation reader, generation and ownership references in a query-only transaction and must never write a remediation record or restore trust. Specific interfaces must be reconciled with the accepted implementation before use. All outputs are advisory; no operational execution is authorized.

## 6. Monitoring, runtime and acceptance

Add authenticated read-only monitoring for Layer 7, with explicit unavailable/unknown/conflicting states, a strict allowlist of aggregates and fixed non-operational flags. Exclude raw identifiers, digests, configurations and credentials. The dashboard must clear stale or unauthorized data and must render only validated responses with safe text nodes. End-to-end regression must demonstrate isolation from Layers 3–6, inherited authentication, exact scope matching and no unintended state changes. Final acceptance requires actual isolated backend startup, authenticated endpoint verification, Firefox rendering and responsive width checks, invalid-key clearing and restart persistence. Record any unverified exact widths and probe fallbacks truthfully. Controlled runtime success does not imply live privileged infrastructure enforcement.

## 7. Accepted engineering allocation

| Major step | Scope | Acceptance target |
|---|---|---|
| 55 | Initialization and architectural specification | Permanent architecture and roadmap |
| 56 | Privileged infrastructure security domain models | Immutable exact metadata contracts |
| 57 | Infrastructure asset inventory and lifecycle management | Versioned bounded inventory and transition validation |
| 58 | Privileged account and administrative identity references | Exact account scope and independent identity lifecycle references |
| 59 | Privileged access management policy validation | Advisory default denial and explicit deny precedence |
| 60 | Administrative session monitoring and lifecycle security | Session state, expiry and chronology references |
| 61 | Infrastructure configuration and integrity monitoring | Scoped baseline and digest comparison |
| 62 | Management-plane security and trust-boundary validation | Independent management boundary and trust context references |
| 63 | Privileged operation telemetry and security-event processing | Bounded synthetic event normalization and integrity |
| 64 | Privileged infrastructure threat classification | Independently recomputed advisory indicators |
| 65 | Layer 7 ASLFR integration | Read-only recovery reference assessment |
| 66 | Layer 7 CADR integration | Read-only strategy transition assessment |
| 67 | Layer 7 ACRR integration | Read-only remediation reference assessment |
| 68 | Monitoring API, dashboard and end-to-end regression | Authenticated monitoring and cross-domain regressions |
| 69 | Final runtime acceptance, documentation and Layer 7 closure | Actual isolated browser and backend acceptance |

The Phase 6 authoritative allocation is unchanged. Each major step retains independent Gates A–F, two logical substeps, full candidate and installed regression identities, mandatory safe cleanup, Git staging review, commit, push and durable closure. The next step begins only after the preceding remote baseline and closure are validated. Storage checks retain the 70 percent routine threshold, 10 GiB actual available project reserve and 64 MiB temporary filesystem reserve. Stop safely if reserves or acceptance prerequisites fail. Preserve historical evidence and runtime data. Grouping does not waive any gate or grant operational authority.

**END OF LAYER 7 ARCHITECTURE**
