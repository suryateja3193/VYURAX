# VYURAX

**Adaptive, Self-Recovering Cybersecurity Defense Architecture**

VYURAX is a research and development cybersecurity prototype designed around coordinated defensive formations, autonomous same-layer recovery, adaptive defensive rotation, durable security-event processing, and a future direction for constrained AI-assisted security analysis and orchestration.

**Release:** Prototype v0.1

**Classification:** Research and controlled laboratory prototype

---

## 1. Architectural Overview

VYURAX uses two corresponding eight-layer defensive formations:

- **Chakravyuham:** Primary defensive formation, coordinated clockwise.
- **Chakrashakata:** Secondary defensive formation, coordinated anticlockwise.

The formations use opposing logical coordination and independent component identities.

The architecture is based on the following principles:

1. Same-layer, same-formation component replacement.
2. Durable recovery ownership and recovery-state validation.
3. Independent primary and secondary defensive coordination.
4. Controlled threat-event propagation between formations.
5. Health-validated defensive rotation.
6. Human approval and policy constraints for sensitive actions.

The opposing rotation and autonomous same-layer replacement principle is a central architectural feature of VYURAX.

## 2. Eight-Layer Defensive Architecture

| Layer | Security responsibility |
|---|---|
| 1 | External Perimeter Defense |
| 2 | Network Segmentation and Traffic Control |
| 3 | Identity and Access Security |
| 4 | Endpoint and Workload Security |
| 5 | Application Security |
| 6 | Data Protection and Privacy |
| 7 | Privileged Infrastructure Security |
| 8 | Critical Asset Protection |

Each primary layer has a corresponding secondary layer.

The prototype models active and standby component roles within the two formations.

## 3. Core Security Mechanisms

### Autonomous Same-Layer Failover and Recovery (ASLFR)

ASLFR manages component health, same-layer replacement, recovery ownership, durable recovery records, and compromised-component fencing.

Recovery operations use explicit states and safeguards to prevent conflicting ownership.

### Continuous Adaptive Defensive Rotation (CADR)

CADR coordinates controlled defensive rotation using health checks, policy validation, and operational safeguards.

The prototype limits rotation frequency to five rotations per formation and layer within a 60-second window.

### Durable Security Event Infrastructure

The event infrastructure provides:

- Authenticated security events using HMAC-SHA256.
- Event freshness validation.
- SQLite-backed persistence.
- Durable event delivery and acknowledgement.
- Retry and idempotency safeguards.
- Primary and secondary event exchange.

### Layer 1 Security Integration

The initial security technology integration includes:

- Passive Suricata EVE telemetry ingestion.
- Input validation and sensor identity.
- Durable ingestion checkpoints.
- Security-event propagation.
- Firewall policy evaluation and action auditing.

The firewall policy engine is dry-run only. It does not modify host firewall rules or execute firewall commands.

### Monitoring and Dashboard

VYURAX includes a FastAPI monitoring interface and dashboard.

Monitoring capabilities include:

- System overview and health.
- Component and formation status.
- ASLFR recovery information.
- CADR rotation information.
- Event delivery information.
- Firewall action audit information.

Monitoring endpoints require API-key authentication.

The dashboard is read-only. Monitoring does not independently initiate failover, rotation, or firewall policy changes.

## 4. Prototype Implementation Status

**Layer implementation boundary**

Layer 1 (External Perimeter Defense) contains the prototype's initial concrete security technology integrations, including passive Suricata telemetry ingestion and dry-run firewall policy evaluation.

Layers 2–8 currently provide architectural definitions and simulated defensive components. Their corresponding real-world security technology integrations have not yet been implemented.

The prototype currently includes:

- Eight-layer architectural registry.
- Primary and secondary formation simulation.
- 32 simulated security components.
- ASLFR recovery and fencing.
- CADR rotation safeguards.
- Durable SQLite event infrastructure.
- Authenticated event exchange.
- IntegrationEngine orchestration.
- Suricata telemetry adapter.
- Dry-run firewall policy engine and audit trail.
- Authenticated monitoring API.
- Read-only monitoring dashboard.
- End-to-end, recovery, security, and performance tests.
- Integrated local runtime factory with persistent configuration and dependency initialization.

See [Implementation Status](docs/IMPLEMENTATION_STATUS.md) for the detailed capability inventory and remaining work.

## 5. Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core implementation |
| FastAPI | Monitoring API |
| Uvicorn | ASGI application server |
| SQLite | Durable prototype persistence |
| pytest | Automated testing |
| Suricata | Layer 1 passive IDS telemetry |

Dependencies are pinned in `requirements.txt`.

## 6. Development Environment Setup

The recorded development environment uses Kali Linux and Python 3.14.7.

Enter the repository directory:

```bash
cd /path/to/VYURAX
```

Activate the existing virtual environment:

```bash
source venv/bin/activate
```

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

The virtual environment should display `(venv)` in the terminal prompt when active.

## 7. Starting the Monitoring Runtime

Configure the three required runtime environment variables as
described in [Deployment and Setup](docs/DEPLOYMENT.md).

Start the integrated local monitoring application from the repository
root with the virtual environment active:

```bash
python -m uvicorn backend.app.runtime:create_runtime_app --factory --host 127.0.0.1 --port 8000
```

Open the dashboard:

http://127.0.0.1:8000/

The dashboard requires the monitoring API key. It keeps the key
in memory, so you must enter it again after refreshing the page.

The default backend.app.main:app remains available for application
development without automatic runtime dependency initialization.

Stop the server with `Ctrl+C`.

## 8. Running the Test Suite

Run all tests:

```bash
env -u VYURAX_MONITORING_API_KEY python -m pytest -q
```

Run Python compilation checks:

```bash
python -m compileall -q backend tests scripts
```

Run source-control whitespace validation:

```bash
git diff --check HEAD
```

The recorded regression result after runtime bootstrap integration is
**571 passed in 3.24 seconds**. Run the suite again to establish the
result for your current checkout.

See [Testing and Validation](docs/TESTING.md).

## 9. Documentation

| Document | Description |
|---|---|
| [Architecture](docs/ARCHITECTURE.md) | Architecture and design principles |
| [Implementation Status](docs/IMPLEMENTATION_STATUS.md) | Implemented capabilities and future work |
| [Security](docs/SECURITY.md) | Security boundaries and safeguards |
| [Deployment](docs/DEPLOYMENT.md) | Environment setup and application startup |
| [Testing](docs/TESTING.md) | Test strategy and validation |
| [Operations](docs/OPERATIONS.md) | Monitoring and operational guidance |
| [Changelog](CHANGELOG.md) | Release history |

## 10. Security and Operational Limitations

VYURAX Prototype v0.1 is not production-ready.

Important limitations include:

- The integrated runtime is intended for local research and monitoring,
  not production deployment.
- Runtime startup does not automatically initiate failover, defensive
  rotation, or event propagation.
- Production process supervision, deployment hardening, and runtime
  security integration remain future work.
- No production deployment certification.
- No production TLS lifecycle management.
- No production secret-management system.
- No distributed monitoring consistency guarantee.
- No production backup and recovery automation.
- No independent penetration-test certification.
- No complete browser-based JavaScript runtime validation.
- The integrated runtime currently initializes CADR with an empty policy-rule collection. A complete operational adaptive security policy set remains future work.

The prototype must be evaluated in a controlled and isolated environment.

Do not interpret simulated defensive components as deployed production security controls.

Do not assume that AI-assisted orchestration can independently override security policies or grant itself privileges.

## 11. Development Direction

The long-term objective is to evolve VYURAX through controlled, layer-by-layer implementation:

1. Validate the defensive architecture.
2. Strengthen recovery and coordination guarantees.
3. Integrate real security technologies.
4. Improve telemetry correlation and threat detection.
5. Introduce carefully constrained AI-assisted analysis.
6. Validate deployment, resilience, and security independently.

The initial implementation focuses on Layer 1 while maintaining the architecture for all eight layers.

---

**VYURAX — Adaptive, Self-Recovering Cybersecurity Defense Architecture**

Prototype v0.1 | Research and Development
