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

## Current verification baseline

### Permanent regression

| Validation | Accepted result |
|---|---:|
| Complete permanent regression | 12,811 passed |
| Major Step 14 consolidated regression | 175 passed |
| Major Step 14 new permanent cases | 175 |
| Step 15B candidate regression | 12,811 passed |
| Step 15B installed regression | 12,811 passed |
| Step 15B ignore-policy probes | 39 passed |

The candidate and installed runs exercise the same permanent
test inventory. Their execution counts must not be combined
and represented as distinct permanent tests.

### Runtime and browser acceptance

Step 15C exercised an actual loopback runtime, disposable SQLite
database, temporary credentials and Firefox.

Verified within the tested scope:

- 32 logical components, eight layers and both formations.
- Ten authenticated monitoring endpoints.
- Missing and incorrect API-key rejection.
- Layer 1 read-only method restrictions.
- Automatic and manual dashboard refresh.
- Layer 1 protected-display clearing and reconnection.
- No authentication persistence across the tested reload.
- Restart preservation of logical component state.
- Zero captured JavaScript exceptions and console errors.
- Eleven supplied screenshot images reviewed for visible layout defects.

Top-level Firefox content widths were 1366, 1024, 768 and
450 pixels. Exact 390-pixel content was verified using a
same-origin Firefox iframe.

Native mobile-device verification, full-page visual coverage
and formal accessibility compliance were not established.

### Controlled performance evidence

Major Step 14 recorded 42 benchmark scenarios:

- Eight original EventStore benchmark scenarios.
- Sixteen updated EventStore benchmark scenarios.
- Three observation-processing benchmark scenarios.
- Fifteen in-process monitoring API benchmark scenarios.

The accepted benchmark measurements included 56,000 event
writes, 3,000 observation evaluations and 1,500 measured
API requests across the recorded scenarios.

Representative updated EventStore throughput was approximately
207-243 events per second in the recorded environment.

Observation-processing throughput was approximately
2,001-2,064 evaluations per second across the tested
concurrency levels.

The four-thread observation scenario recorded approximately
0.735 ms p95 latency and 131.491 ms maximum latency.

The measurements are environment-specific and include
software and thread scheduling overhead. The API measurements
used an in-process TestClient, not an external network.

They do not establish production throughput, live security
response latency or a production performance guarantee.
The cause of EventStore contention has not been established.

### Release regression status

Step 15E completed the isolated Prototype v0.3 release
regression: 12,811 passing cases in 172.41 seconds, with
zero failures, errors or skipped cases.

Final documentation maintenance and acceptance remain
subject to the Step 15F verification gates.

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

# VYURAX Testing and Validation

## 1. Purpose

This document describes the testing strategy, validation procedures,
performance measurements, and known testing limitations for
VYURAX Prototype v0.2.

The test suite validates the implemented prototype behavior. Passing
tests do not establish production readiness or guarantee security
against all attack scenarios.

## 2. Test Environment

The recorded development environment:

| Component | Version |
|---|---:|
| Python | 3.14.7 |
| pytest | 9.2.0 |
| FastAPI | 0.165.0 |
| Uvicorn | 0.54.0 |
| SQLite | Python standard-library integration |

Tests are executed from the repository root using the active
Python virtual environment.

## 3. Test Coverage Areas

The original v0.1 release contained 22 test modules.
The accepted Phase 3 baseline contains 84 permanent test modules,
including tests covering:

- ASLFR failover, fencing, recovery, and ownership.
- CADR rotation safeguards and coordination.
- Component registration, status, and persistence.
- Primary and secondary deployment simulation.
- End-to-end integration workflows.
- Event exchange and authentication.
- Event management and event queues.
- EventStore persistence, outbox, inbox, and delivery.
- Firewall action auditing and policy validation.
- IntegrationEngine retries and propagation.
- Layer registry and policy validation.
- Monitoring API authentication and responses.
- Monitoring application and dashboard behavior.
- MonitoringService source aggregation and failure isolation.
- Suricata telemetry parsing, checkpoints, and file ingestion.
- Runtime bootstrap configuration, dependency integration, startup,
  shutdown, and persisted-state restoration.

## 4. Running the Complete Test Suite

Run from the repository root using a dedicated disk-backed
temporary directory with runtime configuration excluded:

```bash
mkdir -p "$HOME/VYURAX-pytest-tmp"
test_base=$(mktemp -d "$HOME/VYURAX-pytest-tmp/regression-XXXXXXXX")
env -u VYURAX_MONITORING_API_KEY \
    -u VYURAX_EVENT_STORE_PATH \
    -u VYURAX_EVENT_SHARED_SECRET \
    -u PYTEST_ADDOPTS \
    python -m pytest -q --basetemp="$test_base/pytest"
```

The accepted installed regression recorded:

`7738 passed in 146.40s`

The isolated candidate recorded 7,738 passed in 140.20 seconds.

The original v0.1 release recorded 571 passing tests.

These are recorded results, not guarantees for future changes.

## 5. Python Compilation Validation

Run:

```bash
python -m compileall -q backend tests scripts
```

No output indicates that Python compilation completed without
reported errors.

## 6. Source-Control Whitespace Validation

Run:

```bash
git diff --check HEAD
```

Resolve whitespace errors before committing changes.

## 7. EventStore Performance Benchmark

The repository includes:

`scripts/benchmark_event_store.py`

The benchmark evaluates SQLite EventStore write throughput and
latency under configurable thread concurrency.

Inspect the available options with:

```bash
python scripts/benchmark_event_store.py --help
```

The benchmark records:
- Persisted event throughput.
- p50 write latency.
- p95 write latency.
- p99 write latency.
- Pending event count and persistence verification.

Recorded 5,000-event repeated benchmark averages:

| Concurrency | Shared EventStore | Independent EventStores |
|---|---:|---:|
| 1 | 2,360 events/s | 2,398 events/s |
| 4 | 2,072 events/s | 2,240 events/s |
| 8 | 2,024 events/s | 2,153 events/s |

These figures describe the recorded Kali development environment.
They are not universal performance guarantees.

### Benchmark limitations

- The benchmark uses threads, not multiple processes.
- It focuses on EventStore writes.
- It does not measure complete end-to-end event propagation.
- It does not provide comprehensive CPU, memory, or disk-I/O profiling.
- Results depend on SQLite, filesystem, hardware, and workload conditions.

## 8. Recovery and Fault-Injection Validation

ASLFR tests cover:

- Interrupted failover after durable preparation.
- Recovery ownership reservation.
- Rejection of competing recovery operations.
- Concurrent failover serialization.
- Component state rollback when persistence fails.
- Compromised component fencing.
- Standby health validation.
- Recovery journal persistence and restart behavior.

The tests validate controlled failure scenarios. They do not prove
recovery from every possible hardware, operating-system, or
distributed-system failure.

## 9. Security-Boundary Validation

Security tests cover:

- Event HMAC authentication.
- Event freshness validation.
- Monitoring API-key authentication.
- Unauthorized monitoring requests.
- Unconfigured monitoring authentication.
- Firewall policy approval and audit behavior.
- Suricata input validation.
- Durable event ownership and delivery.
- Monitoring source failure isolation.

The monitoring API uses the `X-API-Key` header.

The dashboard retains the entered key in JavaScript memory and does
not use browser local storage, session storage, or cookies.

## 10. Dashboard Testing Scope and Limitations

The original release primarily used structural checks.

Subsequent controlled browser validation included 74 security
assertions, responsive layout checks and seven malformed-response
rejection checks.

This evidence is separate from the permanent pytest inventory.

Comprehensive cross-browser and production-browser assurance
remain future work.

## 11. Regression Acceptance Criteria

Before a prototype release:

1. Run the complete pytest suite.
2. Confirm all tests pass.
3. Run Python compilation checks.
4. Run `git diff --check HEAD`.
5. Review changed files and security-sensitive behavior.
6. Confirm no unintended host firewall changes.
7. Confirm no credentials or secrets are committed.
8. Record any remaining limitations.
9. Verify runtime startup rejects missing or invalid configuration.
10. Verify runtime startup does not trigger failover, defensive
    rotation, or event propagation.

## 12. Testing Classification

VYURAX Prototype v0.2 has automated unit, integration, end-to-end,
recovery, security-boundary, and performance benchmark coverage.

Testing remains limited to the implemented prototype and recorded
development environment. Independent penetration testing,
production-scale load testing, and distributed deployment validation
remain future work.

## 13. ACRR Regression and Performance Evaluation

The ACRR regression covers ownership, lifecycle persistence,
generation tracking, authenticated evidence, approval, quarantine,
forensic evidence, simulated remediation, independent assessment,
reintegration, durable orchestration and historical monitoring.

Both continuous laboratory scenarios begin with actual ASLFR
engine failover and preserve one recovery and remediation identity.

Laboratory reintegration does not authorize operational
trust restoration.

The selected security regression recorded 7,131 passing cases.
Repeated performance measurements recorded 60/60 successful
lifecycle executions and 7,800/7,800 validated monitoring snapshots.

See [ACRR Validation](ACRR_VALIDATION.md).

<!-- VYURAX visual documentation -->

## Engineering validation visual summary

![VYURAX internal engineering validation](assets/validation/engineering-validation.svg)

[High-resolution PNG](assets/validation/engineering-validation.png)

The final installed regression on 15 December 2026 passed 43,671 tests with zero failures, errors or skips. The candidate browser work recorded 132 check executions, and installed runtime verification recorded 28 passing checks. The 687-file figure is the previously verified Phase 9 baseline, not a current repository file count after adding these assets. These results are bounded laboratory evidence, not proof of universal protection or production readiness.
