# Research architecture and evaluation scope

## Starting point

Phase 7 closure accepted 43,361 regression cases, 575 tracked project files and 1,458 protected evidence fingerprints. Accepted commit `a6dbdc66d0fc9d4140463e505b1ae766003c9e88`. Verify the closure and actual Git state at entry; do not infer scientific performance from regression counts.

## Research objectives

- Characterize processing cost, latency, throughput, resource overhead and reliability on the actual VM.
- Compare matched reference architectures and deterministic versus synthetic statistical advisory analysis without changing operational authorization.
- Measure failover, rotation, remediation and formation isolation using existing permitted laboratory interfaces and fixtures; label simulated and actual measured behavior separately.
- Determine whether observed differences justify claims, including negative or inconclusive findings.

## Experimental separation

Immutable accepted source and fixtures -> versioned workloads and labelled experimental variants -> isolated benchmark runner -> bounded raw measurements and failure records -> statistical analysis -> report with limitations. No benchmark writes to the operational EventStore, invokes live firewall changes or enables AI inference in production. Future experiments require documented scenario and workload scope before execution. No external targets, real credentials, raw personal telemetry or unauthorized collection.

The AI provider is disabled by default. Existing local model has synthetic review-order labels and no real-incident validation; no threat risk calibration, live inference or production-readiness claim is established. Phase 8 cannot grant AI execution authority. Research results will state the tested scope, hardware and configuration, sample counts, exclusions and uncertainties.

## Evidence and reproducibility

Use commit and input hashes, scenario identifiers, seeds, actual runtime versions, clock and resource metadata, raw trial results, failures and summary output. Record start/end conditions without recording secrets or host identifiers. Preserve original results and corrections separately. Repository test success is necessary engineering evidence, not a comparative benchmark. No new live operational capability is asserted by this roadmap.
