# VYURAX Layer 4 Endpoint and Workload Protection Architecture

## 1. Classification and inherited baseline

Classification: controlled laboratory research and engineering.

Layer 4 introduces endpoint and workload security reference
capabilities. This specification does not deploy an EDR agent,
endpoint enforcement service, workload isolation mechanism,
or autonomous response system.

The inherited accepted regression baseline is 39,206 tests.
The inherited tracked project inventory contains 393 files.
Layer 3 has completed controlled reference engineering acceptance.

## 2. Defensive formation integration

Primary formation: Chakravyuham.
Secondary formation: Chakrashakata.

Canonical Layer 4 component identities:

- L4-PRIMARY-ACTIVE
- L4-PRIMARY-STANDBY
- L4-SECONDARY-ACTIVE
- L4-SECONDARY-STANDBY

Identifier suffixes describe initial assignments and do not
establish current operational roles.

Recovery must remain within the same layer, formation and
security function. Components must retain independent identities,
ownership boundaries and validated generation references.

The existing 32-component architecture remains unchanged.

## 3. Endpoint and workload inventory

Future inventory models must distinguish physical endpoints,
virtual machines, containers and logical workload references.

Asset identity must not depend solely on a hostname, network
address, process identifier or human-readable display name.

Inventory entries require bounded canonical identifiers,
explicit source references, revisions, lifecycle state and
observation timestamps.

Unknown or conflicting inventory entries must not implicitly
become trusted or authorized assets.

## 4. Endpoint telemetry architecture

Future telemetry processing must distinguish reported observations,
synthetic laboratory observations, verified evidence, unavailable
sources and rejected evidence.

Every accepted observation must carry an explicit asset reference,
source reference, event identity, occurrence timestamp,
observation timestamp and evidence-integrity reference.

Missing evidence must remain unknown or unavailable.
A matching content digest does not establish source authenticity.

Initial implementations must use bounded offline or synthetic
observations. Live host collection requires scope reconciliation.

## 5. Process observation and execution references

Process observations may describe process identity, executable
reference, parent reference, start time and reported state.

Process identifiers alone must not establish stable identity
because identifiers can be reused.

A process reference must be bound to the relevant asset,
execution instance and observation interval.

Untrusted process metadata must never be interpreted as a
command, executable instruction or automatic response request.

Raw credentials, unrestricted environment variables, secret
command-line arguments and sensitive process memory are excluded.

Process creation, termination, suspension and injection are
outside the authorized operational scope.

## 6. File integrity and configuration observations

File-integrity references may describe bounded asset-scoped
object identities, reported content digests, metadata revisions
and observation times.

Path references must not automatically authorize filesystem
access. Future collectors must account for traversal, symlinks,
hard links, mount boundaries and object replacement.

A digest mismatch is a reported integrity indicator, not proof
of malicious modification.

No arbitrary filesystem scanning, file deletion, quarantine,
replacement or permission mutation is authorized.

## 7. Workload and isolation reference architecture

Workload references must distinguish workload identity,
deployment instance, asset binding and configuration revision.

Future isolation-policy evaluation must use explicit,
validated and bounded policy references.

Unknown, missing or conflicting isolation evidence must not
produce an operational permit.

No container manipulation, namespace mutation, network change,
virtual-machine control or workload termination is authorized.

## 8. Endpoint protection and policy evaluation

Initial policy evaluation is reference-only and default-deny.

Policy revisions, asset bindings, workload bindings, applicable
conditions and conflicting decisions must be explicitly validated.

A reference decision is not proof that an operating system,
endpoint agent or workload enforcement mechanism applied it.

Evaluation results must not grant operational authority.

## 9. Security-event and evidence boundaries

Future endpoint security-event processing must preserve bounded
event inventories, deterministic canonical fingerprints,
revision bindings and explicit source availability.

Freshness must be checked against timezone-aware evaluation times.
Future-dated, stale, malformed and conflicting observations require
explicit rejection or uncertainty classification.

Duplicate references must not imply durable cross-call idempotency.
Durable delivery and deduplication require separate verification.

Existing event authentication and exchange boundaries must be reused
where integration is appropriate, without weakening their contracts.

## 10. Endpoint threat classification

Initial classification must produce advisory indicators rather
than independently confirmed compromise findings.

Reported process anomalies, file-integrity discrepancies,
configuration-policy conflicts, suspicious execution references
and workload isolation inconsistencies may require human review.

A recognized indicator does not establish malicious intent.
The absence of a recognized indicator does not establish safety.

No automatic enforcement may be triggered by reference classification.

## 11. ASLFR integration requirements

Future Layer 4 ASLFR integration must reuse existing recovery
ownership, health validation and generation safeguards.

Recovery references must remain within the same layer,
formation and security function.

Unknown health, invalid generations, unresolved ownership,
stale evidence and conflicting state must block reviewable
recovery references.

No actual endpoint fencing, process termination or workload
replacement is authorized by this architecture.

## 12. CADR integration requirements

Future Layer 4 CADR integration must reuse existing strategy
validation, generation tracking, health checks and rate safeguards.

Reference rotation must preserve security-policy boundaries
and must not bypass existing protection requirements.

Detached reference validation is not an operational rotation.
No host configuration or workload-policy mutation is authorized.

## 13. ACRR integration requirements

Future Layer 4 ACRR integration must reuse durable remediation
ownership, validated history and generation contracts.

Remediation references must retain explicit evidence bindings,
outcome classifications and human-review requirements.

An accepted remediation reference does not authorize execution,
restore trust or verify that an external remediation occurred.

Durable operational idempotency must not be claimed without
independent implementation and verification.

## 14. Monitoring and dashboard requirements

Layer 4 monitoring must distinguish:

- Offline reference state.
- Reported runtime state.
- Verified operational evidence.
- Unknown, unavailable, stale and conflicting observations.

Existing API authentication and read-only monitoring boundaries
must be preserved.

The dashboard must not expose credential material, sensitive
process arguments, unrestricted file contents or workload secrets.

The default runtime must not claim a live endpoint agent or
verified workload enforcement without supporting evidence.

## 15. Detailed engineering roadmap

| Major step | Engineering scope |
|---:|---|
| 16 | Initialization and architectural specification |
| 17 | Endpoint and workload security domain models |
| 18 | Asset inventory and lifecycle management |
| 19 | Endpoint telemetry collection and normalization |
| 20 | Process execution monitoring and validation |
| 21 | File integrity and configuration monitoring |
| 22 | Workload security and isolation policy references |
| 23 | Endpoint protection and policy evaluation |
| 24 | Security-event processing and evidence integrity |
| 25 | Endpoint threat classification and detection |
| 26 | Layer 4 ASLFR integration |
| 27 | Layer 4 CADR integration |
| 28 | Layer 4 ACRR integration |
| 29 | Monitoring API, dashboard and end-to-end regression |
| 30 | Final runtime acceptance, documentation and Layer 4 closure |

Layer 4 retains the approved allocation of 15 major steps
and 30 logical substeps within Phase 6.

## 16. Engineering execution and acceptance

Every major step executes engineering gates A through F
sequentially within one comprehensive command.

The existing two logical substeps are retained for historical
roadmap progress accounting.

Preparation, candidate implementation, regression, installation
and engineering acceptance must pass before final Git closure.

Failures must halt subsequent gates and preserve evidence.
Recovery must resume from the actual failed checkpoint.

Regression coverage must include appropriate positive, negative,
malformed-input, freshness, conflict, persistence, concurrency
and integration cases as capabilities are implemented.

Historical accepted regression identities must be preserved.

Storage checks, mandatory safe cleanup, the 70 percent routine
cleanup threshold, the 10 GiB actual available-space reserve
and the 64 MiB temporary-filesystem reserve remain mandatory.

Completed major steps require exact change-set verification,
Git staging, security review, commit, push and remote verification.

## 17. Operational authorization boundary

This architecture authorizes controlled reference development only.

Live endpoint enforcement, process modification, filesystem
mutation, host quarantine, workload isolation, autonomous
defensive execution and privileged operational actions remain
outside the authorized scope.

No operational endpoint capability is established by this
architectural specification.

Independent security assessment and production readiness
are not established.

**END OF LAYER 4 ARCHITECTURAL SPECIFICATION**
