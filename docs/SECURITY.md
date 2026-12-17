# VYURAX - Security Architecture and Boundaries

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
| Tracked repository files | 700 (17 December 2026; 699 at navigation baseline) |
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

### Navigation correction security boundaries

The dashboard remains a read-only monitoring interface.

Direct authenticated HTTP requests returned HTTP 200 for all 18
registered monitoring endpoints. Missing and incorrect credentials
were rejected with HTTP 401 during the installed validation exercise.

The navigation correction does not enable autonomous execution,
operational trust restoration, live AI inference or production
security enforcement.

These results establish the recorded authentication and navigation
behavior, not a comprehensive independent security assessment.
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

## Current security engineering boundaries

### Security mechanisms

| Control | Implemented research scope |
|---|---|
| Event authentication | HMAC-SHA256 |
| Replay protection | Freshness validation and idempotency |
| ASLFR | Same-layer and same-formation recovery safeguards |
| ACRR | Durable ownership, verification and approval contracts |
| CADR | Health and policy constrained rotation |
| Persistence | Durable SQLite security and lifecycle records |
| Monitoring | Authenticated read-only API and dashboard |
| AI advisory | Deterministic validation and authorization separation |

These controls have been exercised within the recorded
controlled research engineering scope.

### Credential and monitoring security

Monitoring API credentials must not appear in source control,
screenshots, recordings, URLs or public documentation.

The accepted dashboard retains the monitoring credential
in memory rather than persistent browser storage.

Loopback binding and API-key authentication do not replace
production TLS, managed identities, network isolation or
secret rotation.

### Evidence and trust boundaries

Synthetic, supplied, historical and operational evidence
must remain distinguishable.

Evidence consistency does not prove authenticated live health.

Unresolved ownership, generation mismatches, fencing,
authorization failures and reconciliation requirements
must not be bypassed.

### AI-security authorization

AI recommendations cannot independently authorize privilege
changes, security-control modification, remediation,
trust restoration or operational execution.

Live inference and operational authority remain disabled.

### Publication security review

**Final publication credential review — 17 December 2026**

The historical Gitleaks scan produced nine generic API-key
pattern findings. Contextual review classified six as logical
component dictionary identifiers and three as credential
revocation test operations.

No genuine credential exposure was identified among these nine
reviewed findings. This is a scoped internal engineering review,
not comprehensive independent security certification.



The recorded publication review included repository and
historical-object pattern checks and comparisons against
configured monitoring and event-signing credentials.

No matching configured credential was identified within
the reviewed scope.

Pattern-based review is not comprehensive certification.

The promotional poster is an AI-generated composition.
Original authenticated laboratory dashboard captures
are provided separately.

### Outstanding production requirements

Independent assessment, operational deployment controls,
risk treatment, authorized pilot validation and an
accountable production release decision remain necessary.

Production deployment remains NO-GO.

See [Threat model](PHASE9_THREAT_MODEL.md),
[Supply chain](PHASE9_SUPPLY_CHAIN.md),
[AI approval](PHASE9_AI_APPROVAL.md) and
[Operational authorization](PHASE9_OPERATIONAL_AUTHORIZATION.md).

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

## Current release security boundaries

### Monitoring authentication

The monitoring API requires a configured X-API-Key credential.
The controlled runtime validation verified valid-key access
and rejection of missing or incorrect keys across ten endpoints.

Protected monitoring responses use no-store cache restrictions.
The dashboard holds its monitoring credential in memory rather
than localStorage or sessionStorage in the tested workflow.

The tested reload did not preserve authentication. The tested
incorrect-key transition cleared the Layer 1 observation display.

These controls do not replace TLS, production identity
management, network isolation or independent security assessment.

### Evidence trust and execution restrictions

Evidence consistency is not authenticated operational health.
Synthetic and supplied observations must not be represented as
independently authenticated live evidence.

Logical recovery, rotation and remediation tests do not
authorize operational execution. Default monitoring is read-only.
The tested Layer 1 monitoring endpoint rejects POST, PUT,
PATCH and DELETE methods.

No operational sensor execution, firewall mutation, automatic
recovery, automatic rotation, automatic remediation, trust
restoration or reintegration is authorized by the release evidence.

### Credential handling

Keep real credentials outside the repository.
Do not include monitoring API keys, signing secrets, personal
access tokens or private keys in source, documentation,
screenshots or shared terminal output.

Repository ignore rules cover common environment variants,
credential directories, runtime databases and private-key
extensions. These rules are preventive repository hygiene,
not a guarantee that secrets cannot be committed.

A visible .env.example must contain sanitized placeholders only.

### Laboratory boundary

Historical laboratory evidence is retained, but current
laboratory isolation has not been revalidated after restart.
No current isolation assurance should be inferred.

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

# VYURAX Security Model

## 1. Security Scope

VYURAX Prototype v0.2 is a research implementation of selected
cybersecurity architecture and orchestration mechanisms.

This document describes implemented controls and their limitations.
It is not a security certification, penetration-test report, or
guarantee that the prototype is resistant to compromise.

## 2. Security Event Authentication

The formation event-exchange implementation uses HMAC-SHA256 to
authenticate security events and verify message integrity.

Implemented validation includes:

- Shared secret must be supplied as bytes.
- Shared secret must contain at least 32 bytes.
- Event timestamps are checked against a configurable freshness window.
- The default maximum clock skew is 300 seconds.
- Event destination and formation identity are validated.
- Duplicate event handling is idempotent.
- Conflicting reuse of an event ID is rejected.
- Accepted event snapshots are protected against mutation.

Both formation-specific EventManager instances must use the same
exchange secret.

The shared secret must be provisioned securely outside source control.
Do not embed production secrets in source files, documentation,
test fixtures, shell history, or committed configuration.

The prototype does not provide a production secret-management,
distribution, or rotation service.

## 3. Durable Event and Recovery State

EventStore uses SQLite for durable application state, including
event outbox and inbox records, recovery records, component state,
and audit information.

The implementation includes transaction handling and persistence
safeguards for important state transitions.

Operational precautions:

- Store the database in a directory with restricted filesystem access.
- Protect database files and backups from unauthorized access.
- Include the database and required recovery data in backup planning.
- Do not assume that a successful local test proves disaster recovery.
- Validate backup restoration before relying on persisted state.

SQLite persistence does not itself provide independent physical
redundancy or protection against compromise of the host.

## 4. ASLFR Recovery Safeguards

ASLFR validates component and standby relationships before recovery.

Implemented safeguards include:

- Same-layer and same-formation replacement constraints.
- Standby eligibility and health validation.
- Fencing of confirmed compromised components.
- Durable recovery journaling.
- Ownership reservations for unresolved recovery operations.
- Rejection of conflicting recovery ownership.
- Handling of interrupted transitions and persistence failures.

A recovery operation that remains unresolved must not be treated as
successfully completed. Reconciliation may be required before another
operation can claim the same recovery ownership.

## 5. CADR Policy Safeguards

CADR validates defensive strategies through PolicyValidator.

The default rotation safeguard permits at most five rotation attempts
per formation and layer during a 60-second window.

The rate limit is an application-level safeguard. It is not a substitute
for independent authorization, deployment verification, or production
change control.

Logical formation rotation does not automatically change network
routes or enforce security controls.

## 6. Monitoring API Authentication

Every monitoring API endpoint requires the `X-API-Key` HTTP header.

The application accepts the key through either:

- The `VYURAX_MONITORING_API_KEY` environment variable.
- The explicit `monitoring_api_key` argument to `create_app()`.

An explicitly supplied factory argument takes precedence over the
environment variable.

Authentication behavior:

| Condition | HTTP response |
|---|---:|
| API key is not configured | 503 |
| API key is missing | 401 |
| API key is incorrect | 401 |
| API key is valid, but MonitoringService is not configured | 503 |
| API key is valid and MonitoringService is configured | Endpoint-specific response |

The comparison uses `secrets.compare_digest`.

The API key is a bearer credential. Anyone who obtains it may access
the monitoring information exposed by the API. Protect it accordingly.

The default application object does not configure a MonitoringService
or an API key. Setting the environment variable alone does not create
the monitoring runtime dependencies.

The integrated runtime factory in `backend/app/runtime.py` validates
the monitoring API key during startup and injects it into the
application together with the MonitoringService.

The runtime factory requires all three configuration values:
`VYURAX_EVENT_STORE_PATH`, `VYURAX_EVENT_SHARED_SECRET`, and
`VYURAX_MONITORING_API_KEY`. Startup fails if required configuration
is missing or invalid.

## 7. Dashboard Credential Handling

The browser dashboard accepts a user-entered API key.

The current implementation:

- Keeps the key in JavaScript memory.
- Sends it in the `X-API-Key` request header.
- Clears the input after connection.
- Clears the in-memory key after an authentication failure.
- Does not use localStorage, sessionStorage, or document.cookie.

The key remains available to page JavaScript while the dashboard is
connected. This does not protect it against malicious scripts,
browser extensions, compromised endpoints, or other client-side attacks.

Use a trusted browser and protect the system running the dashboard.

## 8. Transport Security

The FastAPI application does not configure TLS termination or manage
certificates.

For remote access, place the application behind a correctly configured
HTTPS endpoint or an appropriately secured reverse proxy.

Do not transmit the monitoring API key over untrusted plaintext HTTP.

For local isolated development, restrict access to the development
environment and do not expose the service to untrusted networks.

The documented local runtime binds to `127.0.0.1`. This limits
network access to the local host by default; it does not replace
host security or application authentication.

## 9. Suricata Input Boundary

The Suricata adapter consumes EVE JSON telemetry.

Input protections include:

- Strict JSON parsing.
- Rejection of duplicate JSON object keys.
- Rejection of non-standard JSON constants.
- Object-type validation.
- Bounded input line size.
- Sensor identity validation.
- Checkpoint and processed-record persistence.

The adapter is a telemetry ingestion component. It does not configure
Suricata, control its ruleset, or establish that the sensor itself is
secure.

Protect the EVE log and checkpoint database from unauthorized
modification. Validate file permissions and log rotation behavior
in the target environment.

## 10. Firewall Policy Boundary

The current FirewallPolicyEngine is dry-run only.

It supports policy evaluation, action proposals, approval workflows,
and audit records. It does not execute host firewall commands or
modify operating-system firewall rules.

Do not interpret a proposed or approved action as proof that an
operating-system firewall change was applied.

Any future enforcement integration requires a separate design review,
authorization model, rollback strategy, and isolated validation.

## 11. Monitoring Data Exposure

Monitoring information can include component identities, formation
state, recovery history, event-delivery state, and firewall audit data.

Restrict monitoring access to authorized operators.

The monitoring service combines data from multiple sources. Its
cross-source snapshot is not guaranteed to be atomic. Interpret source
availability, timestamps, and reported errors when evaluating status.

## 12. Deployment Security Checklist

Before any deployment outside an isolated development environment, complete a separate deployment security review. This checklist does not establish production readiness.

- [ ] Use a unique, high-entropy monitoring API key.
- [ ] Keep secrets out of source control and shell history.
- [ ] Use HTTPS for remote access.
- [ ] Restrict network exposure to authorized clients.
- [ ] Apply restrictive filesystem permissions to SQLite databases,
      EVE logs, checkpoints, and backups.
- [ ] Use trusted and independently verified Suricata telemetry.
- [ ] Protect the host and browser used by dashboard operators.
- [ ] Establish backup and recovery procedures.
- [ ] Review monitoring information for sensitive operational data.
- [ ] Test failure handling and recovery in an isolated environment.
- [ ] Complete an independent security review before production use.

## 13. Known Security Limitations

The prototype does not provide:

- Production-grade identity federation or role-based operator access.
- A production secrets vault or automated secret rotation.
- Built-in TLS certificate management.
- Independent host or hardware trust anchors.
- Complete protection against compromised hosts or common-mode failures.
- Production-grade distributed consensus.
- A complete security-control implementation for every layer.
- Independent penetration-test or certification evidence.

VYURAX Prototype v0.2 must not be represented as production-ready
or as a replacement for independently validated security controls.

## 14. ACRR Ownership and Generation Security

ASLFR and ACRR share durable operation ownership safeguards.

Remediation records and verification evidence bind component identity,
active replacement identity, component generations, strategy
generation and policy.

Unresolved operations retain ownership according to lifecycle contracts.
Private persistence methods are not independent authorization boundaries.

## 15. Verification and Approval Authentication

Verification and approval authorities use separate Ed25519
authentication contracts.

Applicable controls include credential ownership, validity periods,
revocation, principal independence, generation binding,
verification-run binding and replay restrictions.

Laboratory assessment and approval artifacts cannot authorize
operational verification or actual component trust restoration.

## 16. Laboratory Recovery Boundaries

Interrupted reservations and executions may require UNCERTAIN
classification. Startup recovery does not automatically redispatch them.

Exclusive startup recovery ownership is an external prerequisite.
The implementation does not independently enforce a distributed lock.

Comprehensive resistance to privileged database editing, backup rollback,
host compromise and actual power loss has not been established.

## 17. ACRR Monitoring Security

ACRR monitoring uses read-only SQLite transactions, query-only mode,
trusted-schema restrictions and database identity checks.

Historical evidence and approval projections do not establish
current authentication or operational authorization.

Monitoring rejects duplicate received X-API-Key values and uses
constant-time comparison.

Matched monitoring routes apply Cache-Control: no-store,
Pragma: no-cache and Expires: 0 to successful responses and handled
HTTP exceptions.

These headers are not guaranteed for unmatched routes, validation
failures, unhandled exceptions or external reverse proxies.

The dashboard validates ACRR response structures and clears protected
monitoring data when authentication fails.

Laboratory orchestration monitoring is disabled by default.

Controlled browser validation is not comprehensive browser
security certification.
