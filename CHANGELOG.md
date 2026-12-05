# Changelog

All notable changes to VYURAX are documented here.

## [0.2.0] - 2026-12-06

### Added

- Durable ACRR lifecycle models, persistence and schema migration.
- Component and strategy generation tracking and trust invalidation.
- Shared ASLFR and ACRR durable operation ownership.
- Authenticated verification evidence and independent approval.
- Ed25519 verification and approval authentication.
- Laboratory quarantine, evidence preservation and simulated remediation.
- Independent laboratory assessment and reintegration validation.
- Durable laboratory orchestration and atomic recovery coordination.
- Read-only ACRR monitoring API and dashboard integration.
- Continuous laboratory lifecycle tests for both formations.
- Explicit httpx2 dependency and recorded environment constraints.
- Consolidated ACRR security and performance validation documentation.

### Security and Safety

- Laboratory artifacts do not authorize operational trust restoration.
- Unresolved ownership and fencing remain enforced.
- Interrupted orchestration is not automatically redispatched.
- Historical monitoring does not establish authentication or authorization.
- Duplicate received monitoring API-key values are rejected.
- Matched monitoring routes apply no-store response controls.

### Recorded Validation

- Complete installed regression: 7,738 passed.
- Complete isolated regression: 7,738 passed.
- Selected security regression: 7,131 passed.
- Continuous laboratory lifecycle scenarios: 2/2 passed.
- Measured lifecycle executions: 60/60 passed.
- Measured monitoring snapshots: 7,800/7,800 validated.
- JSON serialization measurements: 400/400 validated.
- Monitoring capacity regression: 10/10 passed.

### Known Limitations

- Operational ACRR execution and trust restoration remain unimplemented.
- Layers 2-8 remain architectural definitions and simulated components.
- Concurrent monitoring throughput degrades in the measured workload.
- Maximum record-volume and production HTTP scalability are unmeasured.
- Exclusive startup recovery ownership is an external prerequisite.
- No independent production security or readiness certification.

## [0.1.0] - 2026-11-30

Initial documented prototype release.

### Added

- Eight-layer Chakravyuham primary architecture.
- Eight-layer Chakrashakata secondary architecture.
- 32 simulated defensive components across both formations.
- Autonomous Same-Layer Failover and Recovery (ASLFR).
- Durable recovery journal and recovery ownership safeguards.
- Continuous Adaptive Defensive Rotation (CADR).
- SQLite-backed event persistence and delivery.
- HMAC-SHA256 event authentication and freshness validation.
- Primary and secondary event exchange.
- IntegrationEngine orchestration.
- Passive Suricata EVE telemetry integration.
- Layer 1 firewall policy evaluation and audit trail.
- Dry-run firewall policy evaluation without host firewall changes.
- FastAPI monitoring endpoints.
- API-key authentication for monitoring endpoints.
- Read-only monitoring dashboard.
- End-to-end integration tests.
- Performance benchmark for EventStore.
- Recovery, concurrency, fault-injection, and security-boundary tests.
- Architecture, security, deployment, testing, and operations documentation.
- Pinned Python dependencies.
- Integrated local FastAPI runtime factory with persistent SQLite
  configuration and monitoring dependency initialization.
- Runtime startup validation and persisted 32-component topology
  restoration.
- Runtime bootstrap tests covering configuration, authentication,
  lifecycle, and state restoration.

### Security and Safety

- Compromised-component fencing.
- Durable recovery-state validation.
- Same-layer recovery ownership restrictions.
- CADR health checks and rotation rate limits.
- Strict Suricata telemetry input validation.
- Monitoring API-key verification using constant-time comparison.
- Dashboard API key retained in memory rather than browser storage.
- Firewall policy engine restricted to dry-run operation.

### Validation

- Recorded regression result after runtime bootstrap integration:
  571 tests passed in 3.24 seconds.
- Python compilation validation completed.
- Git whitespace validation completed.
- EventStore benchmark exercised at multiple concurrency levels.

### Known Limitations

- The integrated runtime is intended for local research and monitoring,
  not production deployment.
- Runtime startup does not automatically execute failover, defensive
  rotation, or event propagation.
- Monitoring snapshots are best-effort and not globally atomic.
- Browser JavaScript runtime validation remains incomplete.
- No production TLS or secret-management lifecycle.
- No production deployment or independent penetration-test certification.
- Suricata integration is passive telemetry ingestion, not active prevention.

---

VYURAX Prototype v0.1
