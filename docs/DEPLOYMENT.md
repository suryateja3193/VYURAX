# VYURAX - Controlled Laboratory Deployment

<!-- VYURAX_POST_NAVIGATION_ACCEPTANCE_20261215 -->
## Latest accepted navigation and runtime update — 15 December 2026

This dated update supersedes earlier current-status figures in this
document. Historical release and phase-acceptance records remain
unchanged and must be interpreted in their original engineering context.

| Current engineering metric | Accepted result |
|---|---|
| Documentation edition | Research Prototype v1.0 |
| Revised research roadmap | 9/9 phases completed |
| Complete regression | 43,673 passing tests |
| Candidate Firefox navigation checks | 310/310 |
| Installed Firefox navigation checks | 158/158 |
| Combined automated navigation check executions | 468/468 |
| User-confirmed manual navigation acceptance | 10/10 |
| Registered authenticated monitoring endpoints | 18/18 |
| Observed frontend monitoring routes | 17 |
| Sidebar navigation targets | 19/19 |
| Tracked repository files | 699 |
| Defensive formations | 2 |
| Defensive layers | 8 |
| Logical defensive components | 32 |
| Navigation engineering gates | 6/6 |
| Operational execution authority | Disabled |
| Production deployment decision | NO-GO |

Accepted navigation implementation commit:

`5f7bf98ec053b0ba2b64276c871b8fb031ff3d3b`

The navigation correction modifies the frontend and introduces two
permanent regression tests. No backend source changes were made.

The earlier Phase 9 result of 43,671 passing tests and 687 verified
project files remains a historical acceptance record. The latest
43,673-test result was obtained during navigation correction and
subsequently reused after candidate fingerprint reconciliation.

The documentation edition remains v1.0. Application release metadata
was not changed by this navigation correction.

### Post-correction deployment verification

The corrected frontend was verified against its accepted SHA-256
fingerprint and served successfully by the existing runtime factory.

The installed validation environment used isolated runtime storage
and temporary authentication credentials.

A subsequent live runtime exercise used the existing configured
environment and confirmed successful startup, authenticated monitoring
collection and graceful shutdown.

No new deployment dependencies or backend release changes were
introduced by the navigation correction.
<!-- END VYURAX_POST_NAVIGATION_ACCEPTANCE_20261215 -->



**Current documentation edition:** Research Prototype v1.0

**Overall development period:** 14 November - 14 December 2026.

**Research development status:** All nine revised research-prototype phases completed.

**Post-closure dashboard modernization:** Completed on 15 December 2026.

**Classification:** Internally validated research and controlled laboratory prototype.

**Production deployment decision:** NO-GO.

**Operational execution authority:** Disabled.

Version 1.0 identifies the consolidated research-prototype
documentation edition. Earlier application version constants
remain unchanged. No new tagged application release,
independent certification or production authorization is implied.

The current sections supersede conflicting status statements
in the historical reference material. Historical measurements
remain applicable only to their original engineering baselines.

## Current controlled laboratory deployment

### Reference environment

| Component | Configuration |
|---|---|
| Operating system | Kali Linux |
| Python | 3.14.7 |
| Backend | FastAPI and Uvicorn |
| Persistence | SQLite |
| Frontend | HTML, CSS and JavaScript |
| Telemetry | Passive Suricata EVE ingestion |

For a new isolated development environment:

```bash
python3 -m venv venv
source venv/bin/activate
python -m pip install -r requirements.txt -c constraints-kali-py314.txt
python -m pip check
```

Do not recreate an existing accepted virtual environment
unnecessarily.

### Runtime configuration

| Environment variable | Requirement |
|---|---|
| VYURAX_EVENT_STORE_PATH | Authorized absolute SQLite database path |
| VYURAX_EVENT_SHARED_SECRET | At least 32 bytes of hexadecimal-encoded secret material |
| VYURAX_MONITORING_API_KEY | Separately managed monitoring credential |

Generate unique local credentials and keep them outside
version control. Never use public test credentials for
operational purposes.

### Runtime startup

```bash
python -m uvicorn backend.app.runtime:create_runtime_app \
    --factory --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000/` locally.

Loopback binding is intentional. Public network exposure
requires a separate authorized deployment and security design.

### Acceptance expectations

The accepted isolated runtime contained 32 logical components,
17 authenticated monitoring endpoints and six available
general monitoring sources.

Missing and incorrect credentials must be rejected.
Persistence and monitoring behavior must be revalidated
after relevant software or configuration changes.

### Storage and data protection

Evaluate actual available storage before significant test
or deployment work. Preserve accepted evidence, existing
runtime databases and recovery-critical records.

Use separate disposable databases for controlled testing.

### Deployment restrictions

Production deployment, operational AI execution and live
autonomous security actions remain unauthorized.

See [Deployment requirements](PHASE9_DEPLOYMENT_REQUIREMENTS.md),
[Service isolation](PHASE9_SERVICE_ISOLATION.md),
[Backup and restore](PHASE9_BACKUP_RESTORE.md) and
[Production boundaries](PHASE9_PRODUCTION_BOUNDARIES.md).

---

## Historical reference: Prototype v0.3 and earlier

The following material describes earlier engineering baselines. Its release-status statements and historical limitations do not describe current v1.0 status.

### Archived Prototype v0.3 release record

**Target release:** Prototype v0.3 (0.3.0)

**Release status:** Release regression accepted; final engineering acceptance and Git synchronization remain pending.

**Classification:** Research and controlled laboratory prototype.
Not a production-ready operational cybersecurity platform.

**Engineering baseline:** Phase 4, through Step 15E, December 2026.

The current release section below supersedes conflicting earlier
release-status statements in the preserved historical reference.
Historical test results and previous release identifiers remain
valid only for their originally recorded development stages.

## Current controlled deployment guidance

### Environment

Use the accepted Kali Linux development environment and project
virtual environment. Install the repository-pinned requirements
in the appropriate isolated environment.

Current application version: 0.3.0.

### Runtime configuration

The runtime factory is backend.app.runtime:create_runtime_app.

The runtime accepts explicit configuration or the established
environment variables:

- VYURAX_EVENT_STORE_PATH
- VYURAX_EVENT_SHARED_SECRET
- VYURAX_MONITORING_API_KEY

Use an absolute database path, a valid event-signing secret
and a separately managed monitoring credential.

Never place actual credential values in documentation or
version-controlled configuration examples.

### Local controlled startup

From the repository root with the project virtual environment
active and the required configuration already established:

    uvicorn backend.app.runtime:create_runtime_app --factory --host 127.0.0.1 --port 8000

Open the dashboard locally at http://127.0.0.1:8000/.

Supply the monitoring API key through the dashboard's
authentication input. Do not embed it in a URL.

Use a separate temporary database, disposable credentials and
an available loopback port for validation. Do not replace,
delete or repurpose an existing runtime database for a test.

### Validation expectations

The controlled fresh runtime contains 32 logical components.
Authenticated monitoring endpoints should be available.
The default Layer 1 observation provider is not configured,
and no live operational observations should be inferred.

The release is intended for local controlled research.
External exposure or operational deployment is not authorized
by the engineering acceptance evidence.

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

# VYURAX Prototype Deployment and Setup

## 1. Deployment Classification

VYURAX Prototype v0.2 is intended for local development, controlled
testing, and research demonstrations. This guide does not establish
production deployment readiness.

The repository includes an explicit FastAPI runtime bootstrap for
local monitoring. It is not a production-hardened deployment system.

The repository does not currently provide:
- Dockerfile or Compose deployment.
- Automated service installation.
- TLS certificate management.
- Production process supervision.
- A production database migration workflow.
- Production-grade secret management and rotation.

## 2. Prerequisites

Recorded development versions:

| Dependency | Version |
|---|---:|
| Python | 3.14.7 |
| FastAPI | 0.165.0 |
| Uvicorn | 0.54.0 |
| pytest | 9.2.0 |
| cryptography | 51.0.1 |
| httpx2 | 2.16.2 |

Suricata is optional and is needed only for Layer 1 EVE telemetry
integration testing.

## 3. Repository Location

The development repository is `/home/kali/VYURAX`.

```bash
cd /home/kali/VYURAX
```

## 4. Virtual Environment

The existing development environment is named `venv`.

For a new terminal session, activate it with:
```bash
source venv/bin/activate
```

Do not create another environment unnecessarily if the existing
environment is available.

## 5. Dependencies

Install the pinned dependencies:

```bash
python -m pip install -r requirements.txt -c constraints-kali-py314.txt
```
Verify the installed versions:

```bash
python --version
python -m pip show fastapi uvicorn pytest cryptography httpx2
python -m pip check
```

## 6. Runtime Configuration

The runtime factory requires three configuration values:

| Environment variable | Purpose |
|---|---|
| `VYURAX_EVENT_STORE_PATH` | Absolute path to persistent SQLite storage |
| `VYURAX_EVENT_SHARED_SECRET` | Hexadecimal event-exchange secret of at least 32 bytes |
| `VYURAX_MONITORING_API_KEY` | Monitoring API authentication key |

Use a persistent database path. The runtime rejects relative paths
and SQLite in-memory storage.

For local development, create a private configuration directory:

```bash
mkdir -p "$HOME/.config/vyurax"
chmod 700 "$HOME/.config/vyurax"
```

Generate secrets only if they do not already exist. Preserve existing
secrets across restarts:

```bash
umask 077
test -s "$HOME/.config/vyurax/event-shared-secret" || python -c 'import secrets; print(secrets.token_hex(32))' > "$HOME/.config/vyurax/event-shared-secret"
test -s "$HOME/.config/vyurax/monitoring-api-key" || python -c 'import secrets; print(secrets.token_hex(32))' > "$HOME/.config/vyurax/monitoring-api-key"
chmod 600 "$HOME/.config/vyurax/event-shared-secret" "$HOME/.config/vyurax/monitoring-api-key"
```

Configure the runtime environment:

```bash
export VYURAX_EVENT_STORE_PATH="$PWD/data/vyurax-runtime.sqlite3"
export VYURAX_EVENT_SHARED_SECRET="$(cat "$HOME/.config/vyurax/event-shared-secret")"
export VYURAX_MONITORING_API_KEY="$(cat "$HOME/.config/vyurax/monitoring-api-key")"
```

Keep the database and secret files outside version control.
Do not print or commit secret values.

The SQLite database contains persistent component and operational
state. Preserve it across application restarts.

## 7. Starting the Runtime

From the repository root, with the virtual environment active and
all three environment variables configured:

```bash
python -m uvicorn backend.app.runtime:create_runtime_app --factory --host 127.0.0.1 --port 8000
```

The runtime factory constructs the shared EventStore, deployment
components, event managers, ASLFR engine, CADR engine, integration
engine, and MonitoringService during application startup.

Open the dashboard:

`http://127.0.0.1:8000/`

The monitoring API requires the X-API-Key header. The dashboard
prompts for the API key and keeps it in memory; refreshing the page
requires entering it again.

The default `backend.app.main:app` remains available for application
development, but it does not automatically construct the runtime
dependencies. Use the runtime factory command above for the integrated
monitoring application.

Stop the server with `Ctrl+C`.

## 8. Runtime Behavior and Limitations

The runtime bootstrap initializes monitoring dependencies. It does
not automatically execute:
- ASLFR failover.
- CADR defensive rotation.
- Event propagation.
- Firewall policy application.
- Host firewall modifications.

The deployment components represent the prototype's simulated
architecture. Their healthy status does not establish that equivalent
host-level security controls are deployed or enforced.

Monitoring snapshots are best-effort and are not guaranteed to be
atomic across all data sources.

The runtime uses an empty policy-validator configuration by default;
adaptive rotation strategies are not configured by this bootstrap.

## 9. Running Tests

Run the complete test suite without inheriting a locally configured
monitoring API key:

```bash
mkdir -p "$HOME/VYURAX-pytest-tmp"
test_base=$(mktemp -d "$HOME/VYURAX-pytest-tmp/regression-XXXXXXXX")
env -u VYURAX_MONITORING_API_KEY \
    -u VYURAX_EVENT_STORE_PATH \
    -u VYURAX_EVENT_SHARED_SECRET \
    -u PYTEST_ADDOPTS \
    python -m pytest -q --basetemp="$test_base/pytest"
```

Run Python compilation checks:

```bash
python -m compileall -q backend tests scripts
```

Run runtime-specific tests:

```bash
python -m pytest tests/test_runtime.py -v
```

## 10. Layer 1 Integration

The Suricata adapter passively consumes EVE telemetry. It does not
configure or modify the host firewall.

The firewall policy engine is dry-run only. It does not apply host
firewall rules or execute firewall commands.

Use an isolated test environment when validating Suricata telemetry.
Do not connect the prototype to production traffic without a separate
security review.

## 11. Production Readiness Limitations

VYURAX Prototype v0.2 must not be deployed in production.

The following work remains necessary before any production-readiness
assessment:

- Production-grade secret management and rotation.
- TLS and certificate lifecycle management.
- Process supervision and service hardening.
- Database backup, recovery, and migration procedures.
- Multi-process and distributed deployment validation.
- Independent security assessment and operational review.
- Validation of actual host-level enforcement integrations.

VYURAX Prototype v0.2 is a controlled research and development
prototype, not a production-ready security platform.

## 12. Recorded Release Dependency Environment

The recorded Starlette TestClient uses httpx2.

The constraints file captures the 25-package dependency closure
for Kali Linux x86_64 and Python 3.14.

Use a separate virtual environment for reproducibility validation.
The constraints file is environment-specific, not a universal
lockfile or cryptographically hashed supply-chain manifest.

## 13. ACRR Laboratory Isolation

Never use the original runtime database for laboratory
remediation or orchestration experiments.

Use an explicitly configured dedicated laboratory directory
and database.

The laboratory implementation validates canonical paths and
database identity, rejects protected repository locations and
the runtime database filename, and applies link restrictions.

Some protected-path rules are environment-specific.
Review the isolation rules before relocating the project.

Laboratory orchestration monitoring is disabled by default.
Exclusive startup recovery ownership is externally established.
