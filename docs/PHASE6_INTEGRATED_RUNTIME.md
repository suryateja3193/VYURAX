# VYURAX Phase 6 — Integrated controlled runtime acceptance

Step 89 candidate runtime, isolated loopback backend with synthetic credentials and a private SQLite database. The accepted Step 88 commit is `98e80aa7fde6b132c33c122899e9927749181b0a`. Full candidate and installed regressions and Git closure are separate gates.

- Real Firefox 140.15.0; 16 authenticated GET endpoints, including all eight layer endpoints.
- Six Phase 6 advisory reports reconciled against 24 logical component identities; 32 persisted component identities and 16 same-scope pairs verified using the accepted topology reader.
- Shared ownership assessment returned clear reference in the isolated runtime, without acquisition or mutation. Missing and incorrect credentials rejected; mutating HTTP methods rejected on Layers 3–8 advisory endpoints.
- Layer 8 browser rendering, manual refresh, invalid credential clearing, reload reauthentication and controlled restart persistence passed. Durable component fields and journal counts compared; SQLite integrity verified. No claim of byte-identical storage or persistence of offline observations.

| Requested width | Actual width | Layer 8 client width | Layer 8 scroll width |
| ---: | ---: | ---: | ---: |
| 390 | 450 | 408 | 408 |
| 768 | 768 | 509 | 509 |
| 1024 | 1024 | 765 | 765 |
| 1366 | 1366 | 1044 | 1044 |

Exact 390 px is verified only if the actual measured viewport is 390 px. Other panel-specific viewport checks are not claimed by this run. Browser probe modes and screenshots are retained as private engineering evidence. Runtime record SHA-256: `d944c921164e87148afae8f38e4c45b3fed1465fc0ae0c91c8e54df535c0e0d3`.

Reference-only, non-atomic monitoring; no live enforcement, authenticated source provenance, operational health guarantee, autonomous recovery, rotation or remediation, production readiness or Phase 7 authorization.
