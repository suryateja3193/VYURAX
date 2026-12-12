# VYURAX Layer 5 — Controlled Runtime Acceptance

Layer 5: Application Security. Phase 6, Major Steps 31–42.

## Scope and baseline

Step 41 accepted baseline: `189753045491aa24993b6ea4f4c7be1bbb2db0fb`; 41,192 regression tests and 441 tracked files. The original full regression and whitespace-corrected targeted regression were reconciled in Step 41 Gate F. Step 42 adds this document only. Final regression, cleanup and Git acceptance are recorded separately by the engineering closure.

## Implemented reference capabilities

- Immutable application, deployment, route, request, policy, configuration, dependency and observation models.
- Versioned application and deployment inventory and lifecycle management.
- Default-deny advisory request and API policy evaluation, with independent reported identity and authorization context.
- Configuration and dependency integrity comparison and reported vulnerability correlation.
- Bounded event normalization, supplied digest comparison, batch-local deduplication and advisory threat classification.
- Same-layer, same-formation read-only ASLFR, CADR and ACRR reference assessment; inherited ownership and trust-generation contracts.
- Authenticated read-only monitoring API, dashboard and permanent cross-domain regressions.

## Controlled runtime results

A fresh, isolated loopback runtime used its own laboratory SQLite database and synthetic credentials, not the normal runtime database. Real Firefox 140.15.0 was exercised via local WebDriver.

- 13 authenticated monitoring endpoints returned HTTP 200; missing and incorrect keys rejected.
- Layer 5 POST, PUT, PATCH and DELETE rejected; monitoring responses not cached.
- 32 persisted component records and 4 Layer 5 runtime reports; inherited Layer 3 and Layer 4 reports checked.
- 8 offline reference capabilities and 8 assessment domains, all unknown in the default runtime; zero verified live capabilities.
- Manual refresh, invalid-key clearing, reload reauthentication and restart rendering verified.
- Component identity, role, status, generation and journal-count comparisons remained consistent across monitoring and restart. This does not establish byte-identical database state or persistence of offline application assessments.
- SQLite integrity check passed after controlled shutdown.

| Requested width (CSS px) | Actual viewport | Panel client width | Panel scroll width |
| ---: | ---: | ---: | ---: |
| 390 | 450 | 408 | 408 |
| 768 | 768 | 509 | 509 |
| 1024 | 1024 | 765 | 765 |
| 1366 | 1366 | 1044 | 1044 |

Actual measured widths are recorded. A Firefox minimum window width may prevent exact 390-pixel acceptance. The checks cover the Layer 5 panel rather than every dashboard element.

Runtime/browser evidence SHA-256: `6b522269d66d5e1b2327868f428a000fd1e95637ac722f0c7ae2a27c447e6a28`. Screenshots, isolated database and runtime evidence are retained in the private engineering workspace, not committed to the source repository.

## Restrictions and remaining work

Reference-only controlled laboratory implementation. No live application collection, WAF, reverse proxy, API gateway, traffic interception, policy enforcement, application access grant, authenticated evidence provenance, package modification, vulnerability exploitation, live failover, automatic rotation, automatic remediation or trust restoration is established. Operational execution remains unauthorized; human review is required. Monitoring provides separate best-effort, non-atomic snapshots. Matching evidence references do not establish security, exploitability, confirmed compromise or threat absence. No production readiness is claimed.

Engineering completion is limited to this defined reference scope and conditional on successful final regression, cleanup, Git synchronization and closure. Layer 6 is the next engineering scope.
