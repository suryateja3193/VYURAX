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
