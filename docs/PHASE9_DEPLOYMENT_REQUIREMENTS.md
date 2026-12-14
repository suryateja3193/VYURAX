# Phase 9 — Deployment requirements and acceptance criteria

The accompanying requirements JSON defines proposed verifiable acceptance criteria and four profiles: development, isolated integration laboratory, limited pilot and production. No real pilot or production deployment is authorized by this planning document. Development results are not transferable to other profiles without evidence.

## Required acceptance

Before each experiment, declare actual target scope, asset identity, authorization, test dataset, workload, time window, resource budget, expected behavior, measurement method, failure thresholds and rollback. Determine service-specific throughput, tail latency, RTO, RPO and availability objectives from measured workload and accountable owner requirements; these numerical objectives are not yet approved. The previous synthetic research measures advisory computation, not real detection or operational recovery. Use matched, reproducible tests and independently reviewed evidence where required.

Require fail-closed behavior on invalid identities, policy, freshness, custody, generation and authority; no successful unauthorized actions. Preserve deterministic controls independent of AI; no live model execution authority. Reproducible artifacts, safe configuration, monitored boundaries, backups, restore, protected audit and rollback must have evidence. Keep the existing storage thresholds. For production readiness, independently assess and retest findings, obtain accountable risk acceptance and explicit pilot approval, and record a defensible go/no-go. No-go must not be relabeled as production readiness.
