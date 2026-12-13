# VYURAX Phase 6 — Cross-layer integration and acceptance

## Scope and inherited baseline

The existing Phase 6 roadmap allocates six major steps (85–90) and twelve logical substeps for cross-layer integration and final acceptance. Layer 8 closed at Step 84 with 42,869 passing tests, 519 tracked files and accepted commit `f836ee6d874d22e53427db53668193e1f313462b`. Preserve all previously accepted layer artifacts, operational boundaries, regression identities and evidence. These detailed step names refine the existing allocation; they do not authorize new live operations.

| Step | Engineering scope |
|---:|---|
| 85 | Cross-layer architecture and durable component topology reconciliation |
| 86 | Shared operation ownership scope and consistency assessment |
| 87 | Cross-layer authenticated monitoring and read-only consistency assessment |
| 88 | Cross-layer event exchange and recovery/rotation/remediation isolation regression |
| 89 | Integrated runtime, browser and restart acceptance |
| 90 | Final engineering audit, limitations, documentation and Phase 6 closure |

## Integration invariants

Eight layers, two formations and two component identities per layer/formation produce 32 logical components and 16 same-scope pairs. A current role is independent of the historical identity suffix. Pairing requires the same layer, formation and function and exactly one active role and one standby assigned to that active component. Generation and reported status are reference metadata, not health certification. Read-only reconciliation requires a caller-owned query-only transaction with foreign keys enabled. Missing, conflicting or unavailable data must not imply readiness. The cross-layer ownership reader reuses the shared inherited operation ownership contract; it does not acquire or release ownership or perform recovery, rotation or remediation. The union of same-scope ownership reads must agree with the full inventory under the same transaction. Unknown and conflicting ownership remain distinct from clear references.

Monitoring consistency is an offline comparison of independently obtained, authenticated API responses, not an atomic observation. Layer 1 and Layer 2 endpoints remain intact; the six Phase 6 domain reports are checked against logical component identities and inherited persisted inventory and health aggregates. Test isolation uses synthetic credentials and a dedicated temporary runtime database. A successful test does not authenticate source provenance, establish live enforcement, grant access, verify production availability or authorize automated action. No changes to prior operational mechanisms or authentication are authorized by this refinement.

## Acceptance gates

Each major step requires gates A–F, targeted tests where applicable, full candidate and installed regression identity preservation, evidence protection, mandatory safe cleanup, Git commit and push and remote verification. Keep 10 GiB actual available project/test storage and 64 MiB temporary storage; routine cleanup threshold is 70 percent utilization. Never delete protected evidence or the user's actual runtime database. Stop at failed gates and preserve evidence. Step 90 completion requires final integrated runtime and honest documentation of measured limitations. Phase 7 and any expanded operational scope require separate authorization.

**END OF PHASE 6 CROSS-LAYER ARCHITECTURE**
