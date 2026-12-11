# VYURAX Layer 4 — Controlled Runtime Acceptance

Layer 4: Endpoint and Workload Protection. Phase 6, Major Steps 16–30.

## Scope and baseline

The accepted Step 29 baseline is `c89f81deecc9f62487a060a1dcb330e454f6e988` with 40,325 passing regression tests and 420 tracked files. Step 30 adds only this document; all existing files are preserved. The final regression and Git acceptance are recorded separately by the engineering closure, not asserted in advance here.

## Implemented reference capabilities

- Endpoint and workload models and immutable asset inventory lifecycle references.
- Bounded normalized telemetry, process execution references, file integrity and configuration comparison.
- Workload isolation reference assessment and default-deny endpoint policy evaluation.
- Canonical security-event fingerprints, supplied evidence digest checks and batch-local deduplication.
- Deterministic advisory threat indicators; no independent compromise confirmation.
- ASLFR recovery references, CADR strategy transition references and ACRR durable remediation references.
- Authenticated read-only Layer 4 monitoring API and integrated dashboard.

## Controlled runtime results

An isolated loopback backend was started with a new laboratory SQLite database and synthetic credentials, independently of the normal runtime database. Real Firefox 140.15.0 was used through local WebDriver. The runtime checks recorded:

- 12 authenticated monitoring endpoints; missing and incorrect keys rejected.
- Layer 4 POST, PUT, PATCH and DELETE rejected; monitoring responses not cached.
- 32 persisted component records and 4 Layer 4 runtime reports.
- 11 offline reference capabilities, 10 assessment domains, all unknown in the default runtime; zero verified live capabilities.
- Manual refresh, invalid-key clearing, reload reauthentication and restart rendering verified.
- Durable component identity, role, status, generation and journal-count comparisons remained consistent across monitoring and restart. This is not a proof of byte-identical database state or persistence of offline endpoint assessments.
- SQLite integrity check passed after controlled shutdown.

| Requested width (CSS px) | Actual viewport | Panel client width | Panel scroll width |
| ---: | ---: | ---: | ---: |
| 390 | 450 | 408 | 408 |
| 768 | 768 | 509 | 509 |
| 1024 | 1024 | 765 | 765 |
| 1366 | 1366 | 1044 | 1044 |

Actual measured widths are reported rather than assuming the requested width. A browser minimum width may prevent exact 390-pixel acceptance. The responsive checks cover the Layer 4 panel, not every dashboard element.

Runtime/browser evidence SHA-256: `ff17a4597e6a960f0da9f128e7f78d19971f786072f545a48b75558b76588ae0`. Evidence and screenshots are retained in the private engineering workspace, not committed to the source repository.

## Restrictions and remaining work

Reference-only controlled laboratory implementation. No endpoint agent, host telemetry collection, authenticated evidence provenance, policy enforcement, process termination, filesystem mutation, host quarantine, workload isolation, live failover, strategy rotation, automatic remediation or trust restoration is established by this step. Operational execution remains unauthorized; human review is mandatory. No production readiness or comprehensive attack resistance is claimed. The Layer 4 monitor reports separate best-effort snapshots, not an atomic state.

Engineering completion applies only to the defined reference implementation scope and is conditional on successful final regression, cleanup, Git synchronization and closure. Layer 5 is a separate subsequent engineering scope.
