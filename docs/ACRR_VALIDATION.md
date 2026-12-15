# VYURAX - ACRR validation scope notice

**Current documentation edition:** Research Prototype v1.0.

The following historical validation record describes
the original Prototype v0.2 engineering baseline.

Its measurements and lifecycle acceptance results remain
applicable to their original recorded scope.

For current integrated architecture and testing results,
see [Architecture](ARCHITECTURE.md) and [Testing](TESTING.md).

Operational remediation and trust restoration remain
unauthorized.

---

## Historical ACRR validation record

# VYURAX ACRR Validation Report

## 1. Classification

Prototype v0.2 (0.2.0) release.
Controlled laboratory and research validation only.

These results do not certify production security,
availability or performance.

## 2. Engineering Validation

| Evidence | Recorded result |
|---|---:|
| Complete installed regression | 7,738 passed |
| Complete isolated regression | 7,738 passed |
| Selected security regression | 7,131 passed |
| Earlier selected integration regression | 2,448 passed |
| Continuous laboratory lifecycle scenarios | 2/2 |
| Permanent test modules | 84 |
| Backend, test and frontend source inventory | 135 |
| Controlled browser security assertions | 74/74 |
| Malformed-response rejection checks | 7/7 |
| Monitoring capacity regression | 10/10 |

Selected regression categories overlap.
They are not additive and are not code coverage percentages.

## 3. Continuous Laboratory Lifecycle

Both defensive formations were validated through:

- Actual ASLFR engine failover in an isolated database.
- Durable ACRR preparation and ownership.
- Laboratory quarantine and forensic evidence preservation.
- Simulated remediation.
- Authenticated verification evidence.
- Independent laboratory assessment and approval.
- Laboratory reintegration validation.
- Persistent fencing and ownership.
- Historical monitoring after database reopen.

The test harness controls applicable persistence transitions.

The final durable remediation state remains VERIFYING.
Operational trust restoration is denied.

The tests do not demonstrate autonomous production orchestration.

## 4. Benchmark Environment

- Kali Linux x86_64.
- Four available logical CPUs.
- Python 3.14.7.
- SQLite 3.53.4.
- OpenSSL 3.6.3.
- pytest 9.2.0.
- cryptography 51.0.1.
- FastAPI 0.165.0.

## 5. Continuous Lifecycle Measurements

Thirty measured iterations included both formations.
Two additional warm-up iterations were excluded.

All 60 measured scenarios and four warm-up scenarios passed.

| Measurement | Primary | Secondary |
|---|---:|---:|
| Minimum (ms) | 368.000 | 356.000 |
| Median (ms) | 377.000 | 369.500 |
| Mean (ms) | 378.133 | 369.833 |
| p95 (ms) | 389.000 | 379.000 |
| p99 (ms) | 393.000 | 380.000 |
| Maximum (ms) | 393.000 | 380.000 |
| Standard deviation (ms) | 6.286 | 6.159 |


Maximum child-process RSS:
84.438 MiB.

Mean two-scenario process wall time:
1651.540 ms.

These measurements include fixture setup, validation and teardown.
They do not establish actual host-remediation latency.

The p99 statistic from 30 samples is a coarse tail estimate.

## 6. Sequential Monitoring Performance

Each workload contains 1,000 measured snapshots.

Each populated database contains one remediation record,
six verification records, no operational approval records
and one unresolved ownership record.

| Workload | Median (ms) | p95 (ms) | p99 (ms) | Snapshots/s |
|---|---:|---:|---:|---:|
| Empty database | 1.074 | 1.257 | 1.386 | 910.246 |
| Primary populated | 1.788 | 2.428 | 2.713 | 537.896 |
| Secondary populated | 1.684 | 2.231 | 2.554 | 572.049 |


## 7. Concurrent Monitoring

Each concurrency level measured 1,200 snapshots across three runs
using a shared populated primary database and monitoring reader.

| Threads | Median (ms) | p95 (ms) | p99 (ms) | Snapshots/s |
|---:|---:|---:|---:|---:|
| 1 | 1.704 | 2.419 | 2.746 | 557.794 |
| 2 | 4.894 | 6.152 | 7.072 | 401.834 |
| 4 | 17.299 | 22.037 | 23.889 | 234.423 |
| 8 | 38.248 | 53.913 | 59.383 | 203.946 |


All 4,800 concurrent snapshots passed correctness validation.

Throughput decreased and latency increased as concurrency increased.

The benchmark does not isolate Python, SQLite, filesystem
or virtualization scheduling overhead.

## 8. Serialization and Integrity

| Measurement | Recorded result |
|---|---:|
| primary median JSON serialization | 0.0433 ms |
| primary maximum JSON payload | 5076 bytes |
| secondary median JSON serialization | 0.0428 ms |
| secondary maximum JSON payload | 5078 bytes |
| Total serialization measurements | 400 |
| Original laboratory database fingerprints | 60/60 preserved |
| Populated benchmark database fingerprints | 2/2 preserved |
| Total measured monitoring snapshots | 7,800/7,800 |

Warm-up and serialization-associated snapshot collections
are excluded from the measured monitoring snapshot count.

All workloads used isolated databases, not the original runtime database.

## 9. Security Review Boundaries

- Private persistence methods require separately established authorization.
- Laboratory artifacts cannot authorize operational trust restoration.
- Exclusive startup recovery ownership is externally established.
- Interrupted orchestration is not automatically redispatched.
- Historical monitoring does not authenticate evidence or approvals.
- Protected-path rules have environment-specific portability limitations.
- Privileged database tampering resistance is not comprehensively established.
- Backup rollback resistance is not comprehensively established.
- Actual operating-system crash and power-loss consistency remain unverified.
- No independent production security certification has been established.

## 10. Performance Limitations

- Maximum record-volume scalability remains unmeasured.
- Production HTTP throughput remains unmeasured.
- Mixed concurrent read/write workloads remain unmeasured.
- Long-duration operational reliability remains unmeasured.
- No production performance service-level objectives are established.
- Capacity enforcement tests establish rejection behavior, not maximum
  record-volume performance.
- Observed success rates do not guarantee future reliability.

## 11. Evidence Provenance

Implementation baseline commit before final Phase 3 release changes:

`7a2c02cad794a383956e267a1d8434ea173e9207`

The two permanent continuous lifecycle regression cases were
subsequently introduced in Step 15B.

The evidence records Step 15B installed regression,
Step 15C security regression and Step 15D laboratory benchmarks.

Final release regression and GitHub synchronization are
separate acceptance activities.

## 12. Release Conclusion

The ACRR laboratory foundation has substantial implementation,
integration, security and performance validation.

Operational ACRR execution, actual component trust restoration,
production deployment, maximum-volume scalability and real security
integrations for Layers 2-8 remain outside the accepted scope.
