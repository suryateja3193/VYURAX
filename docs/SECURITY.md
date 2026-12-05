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
