# Changelog

All notable changes to VYURAX are documented here.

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
