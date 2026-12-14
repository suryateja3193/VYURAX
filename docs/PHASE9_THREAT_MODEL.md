# Phase 9 — Deployment threat model

Scope: controlled engineering design, not a penetration test or live deployment. The deployment owner must confirm real asset identities, topology, threat actors, dependencies and exposure before any operational integration. No real external targets are authorized.

## Assets and boundaries

- External telemetry and perimeter observations cross an untrusted-input boundary into authenticated, bounded ingestion. Treat source claims as untrusted until independently validated.
- The eight defensive layers and two formations have separate logical identities; privileged adapters and critical assets must be individually scoped. Logical topology does not prove physical or network isolation.
- Monitoring clients cross an authentication and read-only authorization boundary. Management identities, secrets and production credentials must remain separate from test data.
- The ASLFR, CADR and ACRR control plane crosses an authorization and ownership boundary before any change. Require trusted policy, freshness, generation, exact target, conflict exclusion and explicit operational approval.
- AI receives minimized structured data and returns advisory output. Its output never grants authority. Model availability and input/output failure must not disable deterministic controls.
- EventStore, forensic records and audit/backup storage require integrity, confidentiality, access separation, retention and tested recovery. Research evidence is not proof of authentic incident provenance.
- Build and deployment artifacts cross a supply-chain boundary. Independently reviewed release provenance and dependency findings are required.

## Threat and risk process

The accompanying JSON register records twelve design-level risks. Critical and High are qualitative impact priorities, not measured likelihood or CVSS scores. Every risk is OPEN; role assignments are proposed, not verified personnel assignments. Accountable owners must evaluate likelihood and residual risk against actual deployment profiles and independently reviewed evidence. No risk is accepted here. Link each mitigation to the later major steps, record verification and disposition, and block a release on unresolved release-blocking findings. Keep the register and its historical fingerprint intact; subsequent dispositions need a new traceable record.
