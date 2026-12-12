# VYURAX Layer 8 — Controlled Runtime Acceptance

Critical Asset Protection, Phase 6 Major Steps 70–84.

Step 83 accepted commit: `8283b45ebc318b1d8126493afca142f46542f8cc`; 42,869 regression tests and 518 tracked files. Step 84 adds this document only. Final regression, cleanup and Git acceptance are recorded separately.

## Implemented reference scope

Immutable critical asset metadata, inventory and lifecycle validation, access policy, integrity, dependencies, continuity, backup readiness, bounded telemetry, independent advisory threat classification and read-only ASLFR, CADR and ACRR assessment. Authenticated advisory monitoring and cross-layer regression are included.

## Measured controlled runtime results

Real Firefox 140.15.0 used a private loopback backend, synthetic credentials and an isolated SQLite database.

- 16 authenticated endpoints returned HTTP 200; missing and incorrect credentials rejected, Layer 8 mutating HTTP methods rejected.
- 32 persisted component records; 4 Layer 8 component reports; inherited Layer 3–7 monitoring checked.
- 11 offline reference capabilities, 11 unknown assessment domains and zero verified live capabilities.
- Refresh, invalid-key clearing, reload reauthentication, restart persistence and SQLite integrity passed.
- Durable component fields and journal counts compared without claiming byte-identical database contents or persistence of offline assessments.

| Requested viewport | Actual viewport | Panel client width | Panel scroll width |
| ---: | ---: | ---: | ---: |
| 390 | 450 | 408 | 408 |
| 768 | 768 | 509 | 509 |
| 1024 | 1024 | 765 | 765 |
| 1366 | 1366 | 1044 | 1044 |

Actual measured widths are recorded; a Firefox minimum window width may prevent exact 390-pixel acceptance. Probe modes and screenshots are preserved in the private engineering workspace. Runtime record SHA-256: `03ac5fd0a683fa7310df660a859d73c0bdf43f333329d3ade7ffc92f4da47607`.

## Restrictions

Reference-only controlled laboratory engineering. No live asset collection, asset access grant, policy enforcement, backup, restoration, authenticated provenance, automatic recovery, rotation, remediation, trust restoration or production readiness is established. Human review is mandatory. Monitoring is best-effort and non-atomic. Provider-reported timestamps do not verify source freshness or authenticate evidence. Layer 8 completion is conditional on final engineering closure; cross-layer Step 85 is not started by this command.
