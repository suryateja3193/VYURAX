# VYURAX Prototype Operations Guide

## 1. Purpose

This document describes operational considerations for running,
observing, and validating VYURAX Prototype v0.2.

VYURAX is a research and development prototype. These procedures
are intended for controlled local testing, not production operations.

## 2. Operational Architecture

The prototype includes:

- Eight logical security layers.
- Primary Chakravyuham and secondary Chakrashakata formations.
- Simulated deployment of 32 security components.
- Autonomous Same-Layer Failover and Recovery (ASLFR).
- Continuous Adaptive Defensive Rotation (CADR).
- Durable event infrastructure using SQLite.
- Layer 1 passive Suricata telemetry ingestion.
- Dry-run firewall policy evaluation.
- Read-only monitoring API and dashboard.

The monitoring service observes configured components. It does not
independently initiate failover, rotation, or firewall policy changes.

## 3. Starting the Monitoring Runtime

From the repository root, with the existing virtual environment active
and all three runtime environment variables configured as described
in [Deployment and Setup](DEPLOYMENT.md):

```bash
python -m uvicorn backend.app.runtime:create_runtime_app --factory --host 127.0.0.1 --port 8000
```

The runtime factory initializes the shared EventStore, deployment
components, event infrastructure, ASLFR engine, CADR engine,
IntegrationEngine, and MonitoringService.

Open:

`http://127.0.0.1:8000/`

Stop the server using `Ctrl+C`.

The runtime initializes monitoring dependencies but does not
automatically execute failover, defensive rotation, event propagation,
or firewall policy application.

The default backend.app.main:app remains available for application
development without automatic runtime dependency initialization.

## 4. Monitoring API Authentication

Monitoring API requests require the `X-API-Key` header.

The application accepts a key from the `VYURAX_MONITORING_API_KEY`
environment variable or an explicit application factory argument.

For a local development session:

```bash
export VYURAX_MONITORING_API_KEY='replace-with-a-strong-local-key'
```

Remove the variable when it is no longer needed:

```bash
unset VYURAX_MONITORING_API_KEY
```

Authentication responses:

| HTTP status | Meaning |
|---|---|
| 200 | Request accepted |
| 401 | API key missing or invalid |
| 503 | Authentication or monitoring service not configured |

Do not expose the development server to an untrusted network.
Remote deployment requires HTTPS and additional security controls.

## 5. Monitoring API Endpoints

The monitoring router provides these read-only endpoints:

| Endpoint | Purpose |
|---|---|
| `/api/v1/monitoring/health` | Monitoring source health |
| `/api/v1/monitoring/overview` | System overview |
| `/api/v1/monitoring/components` | Component status |
| `/api/v1/monitoring/formations` | Formation status |
| `/api/v1/monitoring/aslfr` | Recovery information |
| `/api/v1/monitoring/cadr` | Rotation information |
| `/api/v1/monitoring/events` | Event delivery information |
| `/api/v1/monitoring/audit` | Firewall action audit information |
| `/api/v1/monitoring/acrr` | Historical ACRR monitoring metadata |

All endpoints require API-key authentication.

## 6. Interpreting Monitoring Results

Monitoring data is collected from multiple application sources.

Interpret source status carefully:

- Healthy: the source returned usable information.
- Degraded: a source is unavailable or a required capability is missing.
- Unavailable: the requested information cannot currently be obtained.

The monitoring service uses best-effort collection. Results from
different sources are not guaranteed to represent one atomic snapshot.

Component state may be live in-memory state, while event and recovery
information may come from persistent storage.

Do not interpret missing metrics as zero.

MTTD and MTTR must not be treated as measured values unless a reliable
measurement source has been implemented.

## 7. Component and Formation Observation

The component monitoring view reports the registered component
identities, roles, layers, and health states.

The prototype models two formations with 16 components each.

Monitoring is observational. It does not independently change
component ownership or promote a standby component.

## 8. ASLFR Operations

ASLFR records failover and recovery state.

Important recovery states include:

- PREPARED
- COMPLETED
- ABORTED
- REQUIRES_RECONCILIATION

Unresolved recovery records require investigation before another
operation attempts to claim the same recovery ownership.

Do not manually modify recovery journal records or SQLite tables
to force a recovery transition.

Use the implemented recovery workflow and its validation safeguards.

## 9. CADR Operations

CADR coordinates controlled defensive rotation.

The prototype includes health validation and safeguards limiting
rotation frequency to five rotations per formation and layer within
a 60-second window.

Monitoring reports rotation information; it does not itself
initiate a rotation.

## 10. EventStore and Persistence

EventStore uses SQLite for durable event, delivery, recovery,
component, and related audit data.

Database paths are supplied explicitly when constructing the store.
The prototype does not establish one universal production database
location.

Operational precautions:

- Preserve database files during testing.
- Do not edit SQLite tables manually.
- Back up the database before controlled recovery experiments.
- Avoid copying a live database without a consistent backup method.
- Validate recovery using the application's supported workflows.

A production backup and restore procedure remains future work.

## 11. Suricata Telemetry

The Layer 1 adapter consumes Suricata EVE JSON telemetry.

It validates input records and uses durable checkpoints to track
file ingestion.

The integration is passive telemetry ingestion. It does not configure
Suricata, change host firewall rules, or provide inline prevention.

Investigate ingestion errors, malformed records, sensor identity,
and checkpoint consistency before trusting reported telemetry.

## 12. Firewall Policy Audit

The firewall policy engine supports dry-run policy evaluation and
audited approval workflows.

It does not execute host firewall commands or directly modify
host firewall rules.

Treat proposed, approved, rejected, applied, failed, and rolled-back
audit states according to their recorded meaning. The current engine
is dry-run only; an APPLIED audit state does not establish that an
operating-system firewall rule was changed.

## 13. Troubleshooting

### Dashboard loads but monitoring endpoints return 503

Check whether the MonitoringService has been configured and injected.
Setting the API key alone is insufficient.

### Monitoring endpoint returns 401

Check that the request includes the correct `X-API-Key` header.

### Monitoring endpoint returns 503 for authentication

Check whether the application has a monitoring API key configured.

### Event propagation remains pending

Inspect EventStore delivery records, retry state, and the relevant
IntegrationEngine configuration.

### Recovery remains unresolved

Inspect the durable recovery record and component ownership state.
Do not manually alter persistent records to bypass recovery safeguards.

### Suricata events are not appearing

Check EVE input format, file accessibility, configured sensor identity,
and checkpoint state.

## 14. Operational Safety

- Run experiments in an isolated lab.
- Keep the development server bound to localhost unless a reviewed
  deployment design requires otherwise.
- Do not expose API keys in logs, screenshots, or source control.
- Do not modify host firewall rules as part of monitoring validation.
- Do not treat simulated components as deployed production controls.
- Review recovery and audit records before interpreting system state.

## 15. Known Operational Limitations

The current prototype does not provide:

- Production-hardened runtime deployment and process supervision.
- Centralized production secret management.
- TLS lifecycle management.
- Distributed monitoring consistency.
- Production backup and restore automation.
- Browser-based JavaScript runtime certification.
- Production incident-response automation.

VYURAX Prototype v0.2 remains a controlled research and development
prototype.

## 16. ACRR Historical Monitoring

The ACRR dashboard reports historical remediation state,
verification metadata, approval metadata and unresolved ownership.

A historical PASSED verification result does not establish
present component trust.

Historical approval records do not authorize new operations.

Interpret available, unavailable and invalid sources explicitly.
Missing information must not be interpreted as a healthy zero.

Laboratory orchestration monitoring is disabled by default.

## 17. Laboratory Recovery and Reconciliation

Use separate laboratory databases for controlled experiments.

Do not manually release claims, remove fencing or force
remediation records to COMPLETED.

Interrupted laboratory orchestration may require UNCERTAIN
classification and controlled review.

Establish exclusive startup recovery ownership externally.
Do not automatically redispatch interrupted execution.

The default runtime does not execute these operations.

## 18. Monitoring Performance Guidance

The recorded four-CPU environment achieved its highest populated
monitoring throughput with one reader thread.

Prefer a single snapshot collector under comparable laboratory
conditions. Additional simultaneous collectors reduced throughput
and increased latency in the measured workload.

This is not a production capacity guarantee.

See [ACRR Validation](ACRR_VALIDATION.md).
