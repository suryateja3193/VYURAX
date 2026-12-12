# VYURAX Layer 5 Application Security Architecture

## 1. Classification and accepted baseline

Layer 5 (Application Protection, called Application Security in the Phase 6 roadmap) is a controlled laboratory research and engineering scope. This document specifies the design; it does not implement a web application firewall (WAF), API gateway, application scanner or operational policy enforcement.

Inherited Layer 4 closure: Major Step 30, all six engineering gates accepted.
Inherited accepted commit: `4abe79cc3d2bb6b3d1aad8d14c824356f3fbae9e`.
Inherited regression baseline: 40,325 passing tests; 421 tracked files.
Inherited Layer 4 acceptance: `docs/LAYER4_ACCEPTANCE.md`.
Layer 4 remains complete within its previously accepted reference-only scope.

## 2. Defensive topology and trust boundaries

Primary formation: Chakravyuham, clockwise logical coordination. Secondary formation: Chakrashakata, anticlockwise logical coordination.

Layer 5 uses four logical component identifiers:

- `L5-PRIMARY-ACTIVE`
- `L5-PRIMARY-STANDBY`
- `L5-SECONDARY-ACTIVE`
- `L5-SECONDARY-STANDBY`

Identifier suffixes describe initial assignments, not authoritative live roles. Component identity, actual role, layer, formation, function, generations and ownership must be verified independently against the existing shared contracts. No cross-layer or cross-formation replacement, no promotion based solely on application observations and no independent mutation of core component state are permitted. Application identity must remain distinct from defensive component identity; their binding requires explicit validation.

Inputs may be synthetic laboratory records or reported references from a future separately authorized source. Neither classification establishes authenticated provenance. All references, including policy, inventory, timestamps, generation context and evidence, are untrusted until validated. Layer 3 identity and authorization results and Layer 4 workload references are separate upstream trust domains, not substitutes for application policy. Layer 6 data-protection and Layers 7–8 operational interfaces are deferred. No application-security module may expand another layer's permissions.

## 3. Planned reference contracts

- Application and deployment identifiers, service/API endpoint references, revisions and explicit lifecycle states. Distinguish application instance, deployment, route, policy and defensive component; prevent identifier substitution and cross-scope bindings.
- Detached, immutable and bounded records with strict type, identifier, digest and UTC timestamp checks. Reject unknown enum values, ambiguous canonical forms, duplicate/conflicting identifiers, malformed collections and stale or future observations. Use a 300-second maximum observation age for advisory evaluation; historical baselines may be older if explicitly versioned and valid for the event time. Define size and count limits in each implementation step.
- Versioned application inventory with deterministic lookup, lifecycle transitions, revision matching, unknown/inactive distinctions and non-mutating assessment. No network discovery or persistent inventory is established by this specification.
- Request and API references: explicitly declared method, canonical route reference, application/deployment scope, policy version, content metadata and reported validation results. Do not retain raw request bodies, credentials, session tokens, cookies, authorization headers or personal data. Do not treat a normalized path as proof of routing equivalence; ambiguous encoding or normalization must fail closed. No request forwarding, replay, live traffic interception or request blocking.
- Advisory allow/deny policy references with explicit denial precedence, default denial and independent identity/authorization context. Missing policy or unverifiable inputs must not grant access. Reported policy decisions do not establish real enforcement or user authorization. Separate the policy version from inventory and deployment revisions.
- Configuration and dependency integrity: supplied manifest references, canonical digests, configuration/dependency versions and reported vulnerability identifiers. Compare only supplied evidence against explicit baselines; unknown, missing, mismatched or stale inputs remain distinguishable. No package installation, patching, scanning or exploit execution. A reported vulnerability is not proof of exploitability or compromise.
- Application telemetry, security-event processing and advisory threat classification: bounded canonical event references, source and deployment binding, supplied evidence digest comparison, duplicate/conflict handling, deterministic categories and explicit unknown/unavailable/rejected states. Candidate indicators include request-validation failures, policy denials and integrity discrepancies; these do not establish malicious intent, confirmed compromise or threat absence. Do not expose raw evidence in monitoring results. Authenticated provenance, durable deduplication and event delivery are separate future contracts.

## 4. Shared defensive integration

ASLFR: validate same-layer, same-formation active/standby references, function, role, reported health/fencing, exact component generation and shared ownership restrictions. Revalidate application evidence independently. A reported application threat is not proof of component failure. No live failover, fencing, claim acquisition or component promotion.

CADR: validate current and proposed strategy identity, sequential revision, preserved application policy/scope, reported component health and rotation history, and ownership conflicts. No live strategy rotation, durable strategy update or policy weakening.

ACRR: reuse validated remediation journal/history, shared ownership and generation contracts and completed recovery binding. Distinguish prepared, unresolved, reconciliation and terminal records; only a validated reference may be presented for human review. No remediation execution, ownership changes, trust restoration or operational reintegration.

Existing ASLFR/CADR/ACRR engine behavior and persistence safeguards are inherited, not reimplemented or weakened. The Layer 5 assessments are advisory; no assessment grants operational authority. Future integration steps must use the actual inherited interfaces and fail closed if a required contract is absent.

## 5. Monitoring and validation

Plan an authenticated read-only Layer 5 monitoring endpoint and dashboard panel using the established monitoring API authentication and response restrictions. Show all four component reports separately from application assessment domains. Unknown, unavailable, rejected, stale and reference-only states must not be rendered as healthy or enforced. Clear protected data after credential failure; reject malformed or authority-bearing projections; do not display request bodies, secrets, raw evidence or sensitive identifiers. Report separate best-effort snapshots, not atomic cross-domain state. Live verified capability count must remain zero until independently established by a separately authorized operational scope.

Each step requires targeted regression where applicable, full candidate and installed regression with preserved historical test identities, source/evidence integrity, bounded failure behavior, security review and verified Git closure. Final Layer 5 acceptance must exercise a loopback-only runtime, isolated database, API authentication and rejection of mutating requests, real Firefox dashboard rendering, measured responsive widths, refresh/credential clearing and restart persistence. Record actual measured widths and remaining limitations. Existing Layer 1–4 interfaces and accepted evidence must be preserved.

## 6. Layer 5 engineering roadmap

The Phase 6 roadmap allocates Major Steps 31–42 (12 major steps, 24 logical substeps) to Application Security. The following detailed allocation is established by this architecture specification; it does not modify the historical Phase 6 roadmap.

| Major step | Engineering scope | Acceptance target |
|---:|---|---|
| 31 | Initialization and architectural specification | Architecture and baseline accepted |
| 32 | Application security domain models | Strict immutable reference contracts |
| 33 | Application inventory and lifecycle management | Versioned detached inventory and lifecycle validation |
| 34 | Application request and API security policy references | Scoped request normalization and advisory policy evaluation |
| 35 | Application configuration and dependency integrity | Baseline comparison and reported vulnerability references |
| 36 | Application telemetry, security-event processing and threat classification | Bounded evidence handling and advisory indicators |
| 37 | Layer 5 ASLFR integration | Read-only recovery-reference validation |
| 38 | Layer 5 CADR integration | Read-only strategy-transition validation |
| 39 | Layer 5 ACRR integration | Read-only remediation-reference validation |
| 40 | Monitoring API and dashboard integration | Authenticated advisory monitoring |
| 41 | End-to-end and cross-domain regression | Integrated reference flow and inherited restrictions |
| 42 | Final runtime acceptance, documentation and Layer 5 closure | Controlled browser/runtime acceptance and Git closure |

Each major step has two logical substeps: engineering acceptance (A) and cleanup/Git closure (B). The current workflow executes both in one comprehensive command, with internal gates A–F, full output capture and automatic Gedit opening. A failed gate stops subsequent work and preserves evidence. No historical acceptance record is rewritten. The next major step begins only after verified closure. Scope changes require explicit reconciliation.

## 7. Storage, source integrity and authorization

Check project, engineering and regression filesystem capacity and temporary filesystem reserves before and after engineering gates and regressions. Maintain at least 10 GiB actual available space on project/test filesystems and 64 MiB in /tmp. Routine cleanup threshold is 70 percent utilization. Perform controlled mandatory cleanup after every completed major step; remove only verified disposable fixtures in the current step's dedicated regression roots. Preserve historical workspaces, runtime data, source, tests, unique logs, credentials, evidence, screenshots and necessary backups. Recheck integrity before staging, commit, push and remote synchronization. Preserve the previous accepted regression inventory and advance the baseline explicitly.

This architecture authorizes controlled reference engineering only. It does not authorize a live WAF or API gateway, privileged deployment, application probing, active vulnerability scanning, exploitation, traffic interception, policy enforcement, credential/account changes, blocking, application configuration changes, package updates, autonomous failover, strategy rotation, remediation or trust restoration. No production readiness, comprehensive attack resistance, live application protection or authenticated evidence provenance is claimed. Human review remains mandatory. New operational scope and Phase 7 require separate authorization.

**END OF LAYER 5 ARCHITECTURE**
