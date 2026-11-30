# VYURAX Testing and Validation

## 1. Purpose

This document describes the testing strategy, validation procedures,
performance measurements, and known testing limitations for
VYURAX Prototype v0.1.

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

The repository contains 22 test modules covering:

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

Run from the repository root:

```bash
python -m pytest -q
```

The recorded regression result after runtime bootstrap integration
was:

`571 passed in 3.24 seconds`

This is the recorded result for the complete test suite at the time
of documentation review. Run the command again after code changes
to establish the current result.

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

## 10. Dashboard Testing Limitation

The development environment did not have Node.js or the previously
checked JavaScript runtime packages available.

HTML and JavaScript structural checks were performed, but a complete
browser-based JavaScript runtime test was not established.

Browser compatibility and interactive behavior require additional
validation.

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

VYURAX Prototype v0.1 has automated unit, integration, end-to-end,
recovery, security-boundary, and performance benchmark coverage.

Testing remains limited to the implemented prototype and recorded
development environment. Independent penetration testing,
production-scale load testing, and distributed deployment validation
remain future work.
