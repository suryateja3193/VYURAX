# VYURAX - SOC Monitoring and Operations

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

### Dashboard operation

Open the local dashboard at http://127.0.0.1:8000/ and provide the
configured monitoring API key through the dashboard authentication
interface.

The navigation sidebar remains accessible while scrolling. Selecting
a navigation target moves the page to that section and updates the
active navigation indicator. Manual scrolling also synchronizes the
highlighted navigation item.

The final recorded live runtime session successfully started, served
the corrected frontend, repeatedly collected monitoring data and
shut down gracefully with exit code zero.

The last recorded filesystem utilization was 76.70 percent, with
21.789 GiB of actual available storage. The mandatory 10 GiB reserve
was satisfied, but the routine 70 percent cleanup threshold remained
exceeded. Broader storage reconciliation remains outstanding.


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

## Current SOC monitoring operations

### Modernized dashboard

The current interface provides:

- SOC Command Center and monitoring-source health.
- Dual defensive formation visualization.
- Defense Component Explorer.
- ASLFR recovery information.
- ACRR remediation and reintegration observations.
- CADR defensive rotation information.
- Security events and firewall audit records.
- Layer-specific security observations.
- SOC intelligence and AI advisory status.

The interface is read-only and does not authorize security
state changes.

### Controlled local startup

From the repository root, with the configured virtual
environment and required runtime variables available:

```bash
python -m uvicorn backend.app.runtime:create_runtime_app \
    --factory --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000/` in a local browser.

Enter the configured monitoring API key through the intended
authentication interface. Never include credentials in
screenshots, URLs, terminal recordings or public documentation.

Stop the foreground runtime using Ctrl+C.

### Accepted laboratory monitoring reference

| Observation | Recorded result |
|---|---|
| Defensive formations | 2 |
| Defensive layers | 8 |
| Logical components | 32/32 |
| Authenticated monitoring endpoints | 17/17 |
| General monitoring sources | 6/6 |
| ACRR monitoring sources | 4/5 |
| Live AI inference | Disabled |
| Operational execution authority | Disabled |

The unavailable ACRR source reported
`LABORATORY_JOURNAL_NOT_CONFIGURED`.

Do not interpret four available ACRR sources as full
availability of all five sources.

### Monitoring interpretation

Healthy monitoring interfaces do not independently prove
healthy operational defenses.

Missing, stale, unknown and unconfigured evidence must
remain distinguishable from verified observations.

Zero pending events or unresolved recoveries does not prove
the absence of real-world security incidents.

### Persistence and recovery boundaries

The isolated runtime validation verified logical component
persistence after restart.

This is not production disaster recovery acceptance.

Preserve runtime databases and historical evidence.
Use separate disposable databases for controlled validation.

Monitoring does not authorize live failover, firewall
mutation, automatic defensive rotation, remediation,
reintegration or operational trust restoration.

See [Deployment](DEPLOYMENT.md), [Security](SECURITY.md) and
[Operational authorization](PHASE9_OPERATIONAL_AUTHORIZATION.md).

<!-- VYURAX visual documentation -->

## SOC dashboard visual reference

The following screenshots were captured from the authenticated isolated laboratory runtime of the installed dashboard on 15 December 2026. Credential input was cleared before capture. The interface is read-only.

### Command center

![SOC command center](assets/dashboard/01-command-center-1920x1080.png)

### Component explorer

![Defense component explorer](assets/dashboard/03-defense-component-explorer.png)

### Recovery and adaptive defense

![Recovery and adaptive defense monitoring](assets/dashboard/04-recovery-adaptive-defense.png)

### SOC intelligence center

![SOC intelligence and AI advisory](assets/dashboard/05-soc-intelligence-center.png)

ACRR orchestration is not configured in this laboratory capture. AI live inference and production operational execution remain disabled. Reported component health is not independent proof of component integrity.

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

## Current monitoring and operational guidance

### Interpret the dashboard correctly

For a controlled fresh runtime the expected logical inventory
contains 32 components across eight defensive layers and two
formations.

Six available monitoring sources indicate availability of the
existing monitoring-source interfaces. The dashboard healthy
status is not proof of healthy operational perimeter defense.

Zero unresolved recovery records or pending events describes
the current logical monitoring snapshot. It does not prove
that no security incidents exist.

### Layer 1 monitoring

The default Layer 1 view contains four component scopes,
seven supported observation domains and 28 possible observations.

With no configured observation provider, the expected
presentation includes:

- Observation provider not configured.
- No live evidence established.
- Zero present advisory observations.
- Zero authenticated observations.
- Indeterminate observation states.
- Advisory-only classification.

Do not reinterpret absent observations as healthy operational
components or successful threat containment.

### Runtime credentials and restart

Manage credentials outside version-controlled source.
Never paste actual keys into shared output.

Use the configured local runtime and authorized database path.
Stop only the process that is known to belong to the intended
runtime instance.

The isolated browser acceptance verified logical component
persistence after restart. It did not establish the behavior
of a live operational sensor or firewall chain.

### Operational restrictions

Do not execute sensor lifecycle actions, modify firewall rules,
change network namespaces or perform automatic recovery,
rotation, remediation or reintegration on the basis of
advisory monitoring data.

Current laboratory isolation must be separately established
before any future authorized operational work.

### Nonblocking dashboard maintenance findings

- Improve scrollbar color consistency with the dark theme.
- Review contrast of secondary text.
- Consider shorter human-readable timestamp presentation.
- Clarify that healthy monitoring status represents the
  monitored source interfaces rather than operational defense.
- Improve future screenshot coverage and reset scroll position
  explicitly before capturing overview images.

These findings do not block the controlled visual acceptance.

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

## Post-navigation portfolio synchronization

Accepted authenticated laboratory dashboard captures:

- [SOC command center](assets/dashboard/01-command-center-1920x1080.png)
- [Dual defensive formations](assets/dashboard/02-dual-defensive-formations.png)
- [Component explorer](assets/dashboard/03-defense-component-explorer.png)
- [Recovery and adaptive defense](assets/dashboard/04-recovery-adaptive-defense.png)
- [SOC intelligence center](assets/dashboard/05-soc-intelligence-center.png)

The dashboard remains a read-only monitoring interface.
Operational execution authority and production authorization
remain outside the accepted scope.
