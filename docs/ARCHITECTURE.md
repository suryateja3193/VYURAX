# VYURAX - Architecture

<!-- VYURAX_POST_NAVIGATION_ACCEPTANCE_20261215 -->
## Latest accepted navigation and runtime update — 15 December 2026

This dated update supersedes earlier current-status figures in this
document. Historical release and phase-acceptance records remain
unchanged and must be interpreted in their original engineering context.

| Current engineering metric | Accepted result |
|---|---|
| Documentation edition | Research Prototype v1.0 |
| Revised research roadmap | 9/9 phases completed |
| Complete regression | 43,673 passing tests |
| Candidate Firefox navigation checks | 310/310 |
| Installed Firefox navigation checks | 158/158 |
| Combined automated navigation check executions | 468/468 |
| User-confirmed manual navigation acceptance | 10/10 |
| Registered authenticated monitoring endpoints | 18/18 |
| Observed frontend monitoring routes | 17 |
| Sidebar navigation targets | 19/19 |
| Tracked repository files | 699 |
| Defensive formations | 2 |
| Defensive layers | 8 |
| Logical defensive components | 32 |
| Navigation engineering gates | 6/6 |
| Operational execution authority | Disabled |
| Production deployment decision | NO-GO |

Accepted navigation implementation commit:

`5f7bf98ec053b0ba2b64276c871b8fb031ff3d3b`

The navigation correction modifies the frontend and introduces two
permanent regression tests. No backend source changes were made.

The earlier Phase 9 result of 43,671 passing tests and 687 verified
project files remains a historical acceptance record. The latest
43,673-test result was obtained during navigation correction and
subsequently reused after candidate fingerprint reconciliation.

The documentation edition remains v1.0. Application release metadata
was not changed by this navigation correction.

### Navigation architecture

The frontend uses section-targeted navigation with scroll-position
synchronization, dynamic viewport offsets, responsive sidebar
positioning and a single active current-location indicator.

Navigation changes affect presentation and page movement only.
They do not authorize recovery, remediation, defensive rotation,
firewall enforcement or AI-directed operational actions.


### Verified monitoring endpoint inventory

All routes below use HTTP GET and the established monitoring
authentication boundary.

| Endpoint | Validated HTTP response |
|---|---|
| `/api/v1/monitoring/health` | 200 |
| `/api/v1/monitoring/overview` | 200 |
| `/api/v1/monitoring/components` | 200 |
| `/api/v1/monitoring/formations` | 200 |
| `/api/v1/monitoring/aslfr` | 200 |
| `/api/v1/monitoring/acrr` | 200 |
| `/api/v1/monitoring/cadr` | 200 |
| `/api/v1/monitoring/events` | 200 |
| `/api/v1/monitoring/audit` | 200 |
| `/api/v1/monitoring/layer1` | 200 |
| `/api/v1/monitoring/layer2` | 200 |
| `/api/v1/monitoring/layer3` | 200 |
| `/api/v1/monitoring/layer4` | 200 |
| `/api/v1/monitoring/layer5` | 200 |
| `/api/v1/monitoring/layer6` | 200 |
| `/api/v1/monitoring/layer7` | 200 |
| `/api/v1/monitoring/layer8` | 200 |
| `/api/v1/monitoring/ai` | 200 |

The observed frontend collection included every listed route except
`/api/v1/monitoring/overview`. The overview route passed direct
authenticated HTTP validation.
<!-- END VYURAX_POST_NAVIGATION_ACCEPTANCE_20261215 -->



**Current documentation edition:** Research Prototype v1.0

**Overall development period:** 14 November - 14 December 2026.

**Research development status:** All nine revised research-prototype phases completed.

**Post-closure dashboard modernization:** Completed on 15 December 2026.

**Classification:** Internally validated research and controlled laboratory prototype.

**Production deployment decision:** NO-GO.

**Operational execution authority:** Disabled.

Version 1.0 identifies the consolidated research-prototype
documentation edition. Earlier application version constants
remain unchanged. No new tagged application release,
independent certification or production authorization is implied.

The current sections supersede conflicting status statements
in the historical reference material. Historical measurements
remain applicable only to their original engineering baselines.

## Current integrated defensive architecture

VYURAX uses two coordinated logical defensive formations.

| Formation | Direction | Logical components |
|---|---|---:|
| Chakravyuham | Clockwise, Layer 1 to Layer 8 | 16 |
| Chakrashakata | Anticlockwise, Layer 8 to Layer 1 | 16 |
| Total | Two distinct coordination scopes | 32 |

Each formation contains eight layers with one active and one
standby logical component per layer.

### Eight-layer engineering architecture

| Layer | Security responsibility | Engineering reference |
|---|---|---|
| 1 | External Perimeter Defense | Health, telemetry and firewall policy contracts |
| 2 | Network Segmentation and Traffic Control | [Architecture](LAYER2_ARCHITECTURE.md) |
| 3 | Identity and Access Security | [Architecture](LAYER3_ARCHITECTURE.md) |
| 4 | Endpoint and Workload Security | [Architecture](LAYER4_ARCHITECTURE.md) |
| 5 | Application Security | [Architecture](LAYER5_ARCHITECTURE.md) |
| 6 | Data Protection and Privacy | [Architecture](LAYER6_ARCHITECTURE.md) |
| 7 | Privileged Infrastructure Security | [Architecture](LAYER7_ARCHITECTURE.md) |
| 8 | Critical Asset Protection | [Architecture](LAYER8_ARCHITECTURE.md) |

All eight layers have completed the controlled research
engineering scope, including security models, policies,
validation contracts and integration references.

The 32 logical components do not represent independently
deployed physical security appliances.

### Recovery and adaptive defense engines

**ASLFR - Autonomous Same-Layer Failover and Recovery**

Provides controlled same-layer and same-formation recovery,
standby eligibility checks, component fencing and durable
recovery ownership.

**ACRR - Autonomous Component Remediation and Reintegration**

Provides controlled remediation lifecycle records,
generation-bound verification, independent approval,
shared operation ownership and reintegration safeguards.

**CADR - Continuous Adaptive Defensive Rotation**

Provides health-aware and policy-constrained logical
defensive rotation with formation and layer coordination.

ASLFR and ACRR share ownership safeguards to prevent
conflicting lifecycle operations. Unresolved ownership
and reconciliation requirements must not be bypassed.

### Authenticated event infrastructure

EventManager, EventExchange, EventQueue, EventStore and
IntegrationEngine support authenticated event processing,
freshness validation, persistent delivery, acknowledgement
and idempotency safeguards.

Formation event exchange uses HMAC-SHA256 authentication.
SQLite provides durable event, component and lifecycle state.

Passive Suricata EVE telemetry and dry-run firewall policy
evaluation do not authorize operational firewall mutation.

### Runtime and SOC monitoring

The integrated FastAPI runtime provides 17 authenticated
read-only monitoring endpoints.

The modernized SOC dashboard presents formation and component
status, recovery, rotation, security events, audit records,
layer-specific observations and AI-security information.

Monitoring snapshots are best-effort and not globally atomic.

### AI advisory architecture

Advisory analysis is separated from deterministic validation,
policy assessment, independent approval and execution authority.

Live AI inference remains disabled. Reference-provider
validation does not authorize operational AI execution.

See [AI architecture](PHASE7_AI_ARCHITECTURE.md) and
[Integrated runtime](PHASE6_INTEGRATED_RUNTIME.md).

### Architecture acceptance boundaries

Logical integration does not establish physical redundancy,
production high availability, operational trust restoration,
live enforcement or production-scale security guarantees.

See [Research prototype closure](PHASE9_RESEARCH_PROTOTYPE_CLOSURE.md)
and [Production boundaries](PHASE9_PRODUCTION_BOUNDARIES.md).

<!-- VYURAX visual documentation -->

## Visual architecture reference

![VYURAX logical architecture](assets/architecture/technical-architecture.svg)

[High-resolution PNG](assets/architecture/technical-architecture.png)

The diagram describes logical coordination, not a verified physical deployment topology. Each of the two formations contains eight security layers with active and standby component roles (32 logical components in total).

### Dual defensive formations

![Actual laboratory dual-formation visualization](assets/dashboard/02-dual-defensive-formations.png)

The screenshot represents reported laboratory component states. Decorative animations do not establish live rotation or failover.

---

## Historical reference: Prototype v0.3 and earlier

The following material describes earlier engineering baselines. Its release-status statements and historical limitations do not describe current v1.0 status.

### Archived Prototype v0.3 release record

**Target release:** Prototype v0.3 (0.3.0)

**Release status:** Release regression accepted; final engineering acceptance and Git synchronization remain pending.

**Classification:** Research and controlled laboratory prototype.
Not a production-ready operational cybersecurity platform.

**Engineering baseline:** Phase 4, through Step 15E, December 2026.

The current release section below supersedes conflicting earlier
release-status statements in the preserved historical reference.
Historical test results and previous release identifiers remain
valid only for their originally recorded development stages.

## Current architecture: Layer 1 controlled integration

### Defensive topology

The primary and secondary formations each represent eight
logical defensive layers with active and standby components.
The complete inventory contains 32 logical components.

The architectural layer sequence is:

1. External perimeter.
2. Network segmentation.
3. Identity and access.
4. Endpoint and workload.
5. Application.
6. Data protection.
7. Privileged infrastructure.
8. Critical asset protection.

Chakravyuham coordinates clockwise and Chakrashakata
coordinates anticlockwise. Their component identities and
coordination scopes remain distinct.

### Layer 1 engineering flow

    Supplied or synthetic observations
        -> health and evidence validation
        -> threat assessment and correlation
        -> advisory event and evidence processing
        -> recovery/rotation/remediation coordination contracts
        -> read-only runtime observation aggregation
        -> authenticated monitoring API
        -> SOC dashboard

This is an architectural relationship between implemented
contracts, not proof that all modules are automatically connected
to live operational tools.

### Recovery, rotation and remediation

ASLFR supports controlled same-layer and same-formation logical
replacement. Component generation and durable recovery records
are used to distinguish current and stale state.

CADR supports constrained logical rotation and associated
policy, revision, health and coordination validation.

ACRR provides remediation records, shared operation ownership,
trust-generation-related contracts and reintegration safeguards.

Operational authority is not granted by advisory evidence or
by successful contract verification.

### Runtime and presentation

The FastAPI application exposes authenticated, read-only
monitoring endpoints. SQLite provides persistent logical state.
The dashboard represents best-effort monitoring snapshots;
live and persisted snapshots are not atomic with one another.

The Layer 1 reader covers four logical component scopes and
seven observation domains, for 28 possible observations.

The default runtime does not automatically populate those
observations with live operational evidence.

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

# VYURAX Architecture

## 1. Purpose

VYURAX is an adaptive, self-recovering cybersecurity defense architecture.
Its design combines layered defensive organization, same-layer failover,
authenticated security-event exchange, policy-constrained defensive
rotation, and operational monitoring.

This repository implements a research prototype. It does not represent
a complete production security platform.

## 2. Primary and Secondary Formations

VYURAX organizes its defensive architecture into two corresponding
formations:

- **Chakravyuham** — primary formation, coordinated clockwise.
- **Chakrashakata** — secondary formation, coordinated anticlockwise.

Both formations contain corresponding security layers. Their logical
coordination directions are opposite:

| Formation | Coordination direction | Layer sequence |
|---|---|---|
| Primary — Chakravyuham | Clockwise | 1 → 2 → 3 → 4 → 5 → 6 → 7 → 8 |
| Secondary — Chakrashakata | Anticlockwise | 8 → 7 → 6 → 5 → 4 → 3 → 2 → 1 |

These directions describe logical coordination order. They do not
indicate physical movement, automatic network rerouting, or automatic
changes to deployed security policies.

## 3. Eight-Layer Defensive Architecture

| Layer | Name | Defensive scope |
|---:|---|---|
| 1 | External Perimeter Defense | External traffic boundaries and perimeter threat detection |
| 2 | Network Segmentation and Traffic Control | Network boundaries, segmentation, and traffic control |
| 3 | Identity and Access Security | Authentication, authorization, and identity protection |
| 4 | Endpoint and Workload Security | Endpoint and workload threat protection |
| 5 | Application Security | Application-level security controls |
| 6 | Data Protection and Privacy | Data confidentiality, integrity, and privacy |
| 7 | Privileged Infrastructure Security | Privileged access and infrastructure protection |
| 8 | Critical Asset Protection | Protection of critical systems and assets |

The primary and secondary formations contain corresponding layers.
Recovery relationships are restricted to the same layer and formation.

## 4. Component Model

The prototype models security components with:

- Formation identity.
- Layer identity.
- Active or standby role.
- Component health and security status.
- Standby ownership and recovery relationships.

The deployment simulation creates 32 components:

- Eight layers per formation.
- Two formations.
- One active and one standby component per layer and formation.

This is a component deployment simulation. It does not mean that
32 independent physical security appliances have been deployed.

## 5. Autonomous Same-Layer Failover and Recovery (ASLFR)

ASLFR coordinates recovery when an active component becomes unavailable
or is confirmed compromised, subject to the engine's validation rules.

Core design properties include:

- Same-layer, same-formation replacement.
- Standby eligibility and health validation.
- Compromised-component fencing.
- Durable recovery journaling.
- Recovery ownership protection.
- Persistence-aware transition handling.
- Explicit handling of interrupted or unresolved recovery.

The recovery journal uses states including:

- `PREPARED`
- `COMPLETED`
- `ABORTED`
- `REQUIRES_RECONCILIATION`

A prepared but unresolved recovery retains its ownership reservation.
The prototype does not authorize an unrelated layer's standby component
to replace the failed component.

## 6. Security Event Infrastructure

The event infrastructure consists of:

- `EventManager` for event creation, authentication, and acceptance.
- `EventExchange` for exchange between primary and secondary formations.
- `EventQueue` for in-memory event queuing.
- `EventStore` for durable event and recovery records.
- `IntegrationEngine` for event propagation and subsystem coordination.

The formation event exchange uses HMAC-SHA256 authentication and
integrity verification. The shared secret must contain at least
32 bytes. The default timestamp freshness window is 300 seconds.

The durable SQLite store supports outgoing event records, incoming
event records, recovery records, component state, and related audit
and telemetry persistence.

The prototype's event exchange is an application-level mechanism.
It is not a substitute for a production transport security design,
secret-management system, or independently secured communication channel.

## 7. Continuous Adaptive Defensive Rotation (CADR)

CADR manages registered defensive strategies and policy-constrained
rotation attempts.

The implementation includes:

- Formation- and layer-specific strategies.
- Policy validation.
- Strategy verification.
- Rotation history.
- Per-formation and per-layer rotation rate limits.

The default rate limit is five rotation attempts per 60-second window.

`RotationCoordinator` separately tracks the logical formation sequence.
Logical coordination does not itself enforce a firewall rule, reroute
traffic, or deploy a security control.

## 8. Layer 1 Technology Integration

The current technology integration focuses on Layer 1.

### Suricata

The Suricata adapter reads EVE JSON telemetry and validates records
before converting accepted alerts into VYURAX security events.

The ingestion workflow includes:

- Strict JSON parsing.
- Duplicate-key and invalid-constant rejection.
- Bounded input line size.
- Sensor identity validation.
- Durable ingestion checkpoints.
- Processed-record tracking.
- Event persistence and propagation integration.

This is passive telemetry ingestion. It does not configure Suricata
or turn the prototype into an inline intrusion-prevention system.

### Firewall Policy Engine

The firewall policy engine provides policy evaluation, proposal,
approval, and audit workflows.

The current implementation is dry-run only. It does not execute
host firewall commands or modify operating-system firewall rules.

## 9. Monitoring Architecture

The monitoring subsystem consists of `MonitoringService`, authenticated
FastAPI endpoints, and a browser dashboard.

The API exposes read-only endpoints for:

- Health.
- Overview.
- Components.
- Formations.
- ASLFR.
- CADR.
- Events.
- Firewall audit history.
- ACRR historical remediation, verification, approval and ownership data.
- Explicitly configured laboratory orchestration metadata.

All monitoring endpoints require the `X-API-Key` header when
authentication is configured.

The dashboard keeps the entered API key in JavaScript memory and
refreshes monitoring data every 15 seconds.

Monitoring is observational. It does not initiate failover, perform
defensive rotation, approve firewall actions, or modify security state.

Monitoring data can combine live in-memory state and persisted records.
A consolidated snapshot is not guaranteed to be atomic across all
subsystems. Source availability and collection errors must therefore
be interpreted explicitly.

## 10. Runtime Bootstrap

The repository provides a FastAPI runtime factory in
`backend/app/runtime.py` for local monitoring.

During application startup, the factory:

- Validates the required runtime configuration.
- Initializes the shared SQLite EventStore.
- Loads or initializes the simulated 32-component deployment.
- Validates the persisted component topology.
- Constructs the primary and secondary event managers.
- Initializes EventExchange, ASLFR, CADR, and IntegrationEngine.
- Constructs the read-only ACRR monitoring reader when available.
- Constructs and injects the MonitoringService.
- Configures monitoring API-key authentication.

The runtime factory does not automatically initiate failover,
defensive rotation, event propagation, or firewall policy application.

The runtime provides an integrated monitoring environment for the
research prototype. It does not establish production deployment or
actual host-level enforcement of the eight-layer architecture.

## 11. AI Integration Boundary

AI-assisted detection, correlation, risk analysis, and recommendations
are architectural goals.

The current repository does not implement a complete autonomous AI
security decision system. AI must not be treated as an implemented
capability merely because it appears in the architecture.

Future AI-assisted actions must remain subject to explicit policy,
authorization, verification, and human approval where required.
AI must not grant itself privileges, disable security controls, or
modify trust anchors.

## 12. Prototype Boundaries

The current implementation is a controlled research prototype.

It does not establish:

- Production-grade high availability.
- Protection against every attacker or compromise scenario.
- Independent physical redundancy.
- Complete endpoint, identity, application, or data-security products
  for all eight layers.
- Production secret distribution or rotation.
- Production TLS termination or deployment hardening.
- A complete AI-based autonomous defense capability.

Deployment, integration, and recovery behavior must be validated in
an isolated test environment before any operational use.

## 13. Autonomous Component Remediation and Reintegration

ASLFR restores modeled defensive availability through validated
same-layer and same-formation standby replacement.

ACRR separately manages the previously affected component through
durable ownership and generation-bound remediation records.

The modeled lifecycle supports the following progression:

```text
PREPARED
  -> QUARANTINED
  -> EVIDENCE_PRESERVED
  -> REMEDIATING
  -> VERIFYING
  -> AWAITING_APPROVAL
  -> REINTEGRATING
  -> COMPLETED
```

FAILED and REQUIRES_RECONCILIATION represent additional failure and
reconciliation paths. AWAITING_APPROVAL may return to VERIFYING.

This lifecycle is not an automatically executing production workflow.
Private persistence methods require independently established
operational authorization.

Shared operation ownership prevents conflicting ASLFR and ACRR claims.
Verification evidence binds remediation identity, component generations,
strategy generation and policy. Verification and approval authentication
use distinct authority contracts.

The continuous laboratory regression reaches VERIFYING and validates
laboratory reintegration while retaining fencing and durable ownership.

## 14. Durable Laboratory Orchestration

The orchestration journal records PREPARED, DISPATCHING, VALIDATED
and UNCERTAIN execution states.

Interrupted operations are not automatically replayed.
Startup recovery requires externally established exclusive ownership.

The default monitoring runtime does not execute the laboratory
orchestration coordinator.

## 15. ACRR Monitoring Architecture

The authenticated read-only endpoint is:

`GET /api/v1/monitoring/acrr`

The five ACRR sources report remediations, verification evidence,
approvals, ownership and laboratory orchestration.

The reader collects historical data through a read-only SQLite
transaction and validates each source independently.

Laboratory orchestration monitoring is disabled by default.
Historical metadata does not establish current authentication,
authorization or component trust.

See [ACRR Validation](ACRR_VALIDATION.md).

## Post-navigation portfolio synchronization

Updated architectural visual references:

- [Technical architecture SVG](assets/architecture/technical-architecture.svg)
- [Technical architecture PNG](assets/architecture/technical-architecture.png)
- [Dual defensive formations](assets/dashboard/02-dual-defensive-formations.png)
- [Component explorer](assets/dashboard/03-defense-component-explorer.png)

These resources represent two eight-layer formations and 32
logical active and standby defensive components within the
accepted research-prototype scope.
