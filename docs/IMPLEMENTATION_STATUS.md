# Prototype v0.3 - Current release record

**Target release:** Prototype v0.3 (0.3.0)

**Release status:** Release regression accepted; final engineering acceptance and Git synchronization remain pending.

**Classification:** Research and controlled laboratory prototype.
Not a production-ready operational cybersecurity platform.

**Engineering baseline:** Phase 4, through Step 15E, December 2026.

The current release section below supersedes conflicting earlier
release-status statements in the preserved historical reference.
Historical test results and previous release identifiers remain
valid only for their originally recorded development stages.

## Current implementation and acceptance status

| Capability | Status |
|---|---|
| Dual eight-layer logical architecture | Implemented |
| 32-component active/standby inventory | Implemented |
| Persistent logical component state | Implemented |
| ASLFR logical failover | Implemented and tested |
| CADR logical rotation | Implemented and tested |
| ACRR ownership and remediation contracts | Implemented and tested |
| Layer 1 health and evidence collectors | Controlled engineering implementation |
| Suricata execution and lifecycle contracts | Controlled engineering implementation |
| Firewall action lifecycle contracts | Controlled engineering implementation |
| Threat classification and correlation | Advisory implementation |
| Threat-event processing | Advisory implementation |
| Layer 1 runtime observations | Read-only advisory |
| Monitoring API and SOC dashboard | Implemented and tested |
| Default live observation provider | Not configured |
| Automatic observation collection | Not implemented |
| Operational evidence authentication | Not established |
| Laboratory isolation for current boot | Not revalidated |
| Live autonomous recovery chain | Not verified |
| Durable operational CADR execution | Not verified |
| Operational automatic remediation | Not authorized |
| Layers 2-8 operational implementation | Pending |
| Production readiness | Not established |

### Acceptance baseline

The accepted permanent test inventory contains 12,811 cases.
Major Step 14 contributed 175 permanent regression cases.
Step 15B retained the complete test inventory while correcting
repository hygiene and runtime/dashboard version metadata.

Step 15C accepted controlled runtime and Firefox behavior
within the tested scope, with documented visual limitations.

Technical documentation updates and the Step 15E release
regression have completed. All 12,811 regression cases passed.
Final engineering acceptance, evidence preservation and Git
synchronization remain pending.

Phase 5 development remains on hold until separately authorized.

### Current implementation boundaries

- Eight logical defensive layers are represented in two opposing
  defensive formations with 32 logical active/standby components.
- Layer 1 provides controlled engineering contracts for health,
  evidence collection, sensor and firewall lifecycle validation,
  threat processing, recovery, rotation, remediation and monitoring.
- These contracts do not constitute authorization to execute
  physical or operational security actions.
- The default runtime observation provider is not configured.
- Domain-specific assessment adapters and automatic observation
  collection are not implemented in the default runtime.
- Operational evidence authentication is not established.
- Current laboratory isolation has not been revalidated.
- Live autonomous recovery, durable operational CADR execution,
  automatic remediation and reintegration are not established as
  operational capabilities.
- Layers 2 through 8 remain logical architecture rather than
  completed operational security implementations.
- Production readiness and production performance are not established.

---

## Preserved earlier-release reference

The following original content is retained for historical and technical reference. Earlier release identifiers, test counts and implementation-status statements describe their original baseline. Use the current release section above for current status and authorization boundaries.

# VYURAX Implementation Status

## 1. Release Identity

| Field | Value |
|---|---|
| Project | VYURAX |
| Prototype version | 0.2 (0.2.0) |
| Release stage | Research prototype |
| Architecture | Eight-layer, two-formation defensive model |
| Primary implementation language | Python |
| API framework | FastAPI |
| Persistence | SQLite |
| Test framework | pytest |

This document describes the implementation in this repository.
Architectural goals that are not implemented are explicitly identified
as future work.

## 2. Implemented Capabilities

| Subsystem | Implementation status | Scope |
|---|---|---|
| Runtime bootstrap | Implemented | FastAPI application factory assembling shared runtime dependencies during startup |
| Layer registry | Implemented | Eight named defensive layers |
| Component manager | Implemented | Component registration, state, roles, and persistence integration |
| Deployment manager | Implemented as simulation | 32 modeled components across two formations |
| Event manager | Implemented | Authenticated event creation and acceptance |
| Event exchange | Implemented | Primary/secondary event exchange |
| Event queue | Implemented | In-memory event queue |
| Event store | Implemented | SQLite persistence for events, recovery, components, and audit data |
| ASLFR | Implemented | Same-layer failover, fencing, recovery journal, and ownership safeguards |
| CADR | Implemented | Policy-constrained strategy registration and rotation |
| Rotation coordinator | Implemented | Opposing logical formation sequences |
| Integration engine | Implemented | Cross-subsystem orchestration and event propagation |
| Suricata adapter | Implemented | Passive EVE telemetry ingestion and checkpointing |
| Firewall policy engine | Implemented as dry-run | Policy proposal, approval workflow, and audit records |
| Monitoring service | Implemented | Health and subsystem monitoring |
| Monitoring API | Implemented | Nine authenticated, read-only endpoints |
| Monitoring dashboard | Implemented | Browser-based monitoring interface |
| ACRR lifecycle and persistence | Implemented | Generation-bound remediation history |
| Shared operation ownership | Implemented | ASLFR and ACRR conflict prevention |
| Verification and approval authority | Implemented | Cryptographic authentication |
| Quarantine and remediation | Laboratory only | Simulated execution |
| Independent assessment | Laboratory only | Authenticated synthetic observations |
| Reintegration | Laboratory only | No operational trust restoration |
| Durable orchestration | Laboratory only | Journaled validation and recovery |
| ACRR monitoring | Implemented | Read-only historical metadata |

## 3. Component Deployment Simulation

The deployment simulation models:

- Two formations.
- Eight layers per formation.
- One active component per layer and formation.
- One standby component per layer and formation.

Total: 32 modeled components.

These components are software representations. They are not 32 independently
deployed physical security appliances.

## 4. Layer 1 Integration

The implemented Layer 1 integration includes:

- Suricata EVE JSON ingestion.
- Strict input parsing and validation.
- Sensor identity and component association.
- Durable ingestion checkpoint handling.
- Security-event creation and persistence.
- Event propagation integration.
- Firewall policy proposal and audit workflow.

Suricata ingestion is passive telemetry collection. The firewall policy
engine does not apply operating-system firewall changes.

## 5. Monitoring Capabilities

The monitoring API provides:

| Endpoint | Purpose |
|---|---|
| `GET /api/v1/monitoring/health` | Monitoring source availability |
| `GET /api/v1/monitoring/overview` | Consolidated operational overview |
| `GET /api/v1/monitoring/components` | Component state |
| `GET /api/v1/monitoring/formations` | Formation coordination state |
| `GET /api/v1/monitoring/aslfr` | Recovery journal information |
| `GET /api/v1/monitoring/cadr` | Defensive strategies and rotation history |
| `GET /api/v1/monitoring/events` | Event-delivery statistics |
| `GET /api/v1/monitoring/audit` | Firewall action audit history |
| `GET /api/v1/monitoring/acrr` | Historical ACRR monitoring metadata |

All nine endpoints require API-key authentication.

The dashboard is read-only and refreshes data every 15 seconds. The integrated runtime factory constructs and injects the shared MonitoringService and configures API-key authentication during application startup.

The default `backend.app.main:app` application remains available without automatic runtime dependency initialization.

## 6. Security Controls Implemented

The repository includes:

- HMAC-SHA256 security-event authentication.
- Minimum 32-byte shared-secret validation.
- Event timestamp freshness validation.
- Duplicate-event and conflicting event-ID handling.
- Durable event outbox and inbox records.
- Recovery journal persistence.
- Same-layer recovery ownership safeguards.
- Compromised-component fencing.
- CADR rate limits.
- Firewall action approval and audit workflow.
- Monitoring API-key authentication using constant-time comparison.
- Read-only monitoring endpoints.

These controls reduce specific implementation risks but do not constitute
a complete production security assurance or independent security audit.

## 7. Automated Test Status

The accepted implementation baseline contains 7,738 passing
regression cases across 84 permanent test modules.

The selected security regression contains 7,131 passing cases.

The original v0.1 release recorded 571 passing cases.

Both continuous laboratory lifecycle scenarios passed while
retaining fencing, ownership and the durable VERIFYING state.

See [ACRR Validation](ACRR_VALIDATION.md).

## 8. Not Yet Implemented or Not Production-Validated

The following remain future work or require additional validation:

- Complete real security-control deployment across all eight layers.
- Production-grade independent physical redundancy.
- Automated production deployment and orchestration.
- Production secret-management and secret-rotation infrastructure.
- Production TLS termination and certificate lifecycle.
- Comprehensive cross-browser validation beyond the recorded controlled browser checks.
- Comprehensive multi-process and distributed concurrency testing.
- Production-scale performance and resource-use benchmarking.
- Complete AI-based detection and decision support.
- Independent penetration testing and security audit.
- Disaster recovery and backup/restore procedures validated in production.
- Production monitoring availability, alerting, and access-control integration.

## 9. Release Classification

VYURAX Prototype v0.2 is intended for controlled development, testing,
demonstration, and research.

It is not certified or validated for direct deployment as an organization's
production cybersecurity defense system.

## 10. ACRR Implementation Boundaries

Operational host quarantine, remediation and trust restoration
are not implemented.

The default runtime provides historical monitoring but does not
automatically execute ACRR laboratory orchestration.

Layer 1 contains passive Suricata integration and dry-run firewall
policy evaluation. Layers 2-8 remain simulated architectural
components without their corresponding real security integrations.

Production AI-assisted security analysis, physical redundancy and
production operational validation remain future work.
