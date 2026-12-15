# VYURAX - Demonstration scope notice

**Current documentation edition:** Research Prototype v1.0.

The earlier demonstration guide describes its original
Prototype v0.3 base release.

For current authenticated dashboard demonstrations, use
[Deployment](DEPLOYMENT.md) and [Operations](OPERATIONS.md).

See the original [SOC Command Center capture](assets/dashboard/01-command-center-1920x1080.png).

Demonstrations must remain read-only and must not expose
credentials or imply live autonomous execution.

---

## Historical demonstration guide

# VYURAX Live Automated Recovery Demonstration

## Classification

Controlled research prototype.
Synthetic laboratory execution only.

The independent demonstration application exercises existing
VYURAX recovery and rotation mechanisms against isolated
logical resources.

It is not a production security deployment and does not
establish operational trust restoration.

## Accepted engineering baseline

- Base release: VYURAX Prototype v0.3.
- Demonstration browser acceptance: 8 December 2026.
- Original protected repository files: 218.
- Demonstration implementation and test files: 22.
- Complete candidate regression: 12,926 passed.
- Complete installed regression: 12,926 passed.
- Demonstration-specific regression: 115 passed.
- Firefox scenario acceptance: 12/12.
- Session reset and historical preservation: 12/12.
- Post-restart historical readback: 12/12.

The complete regression results were established during D8.
D9 verified the installed application through real localhost
HTTP communication and manual Firefox interaction.

## Architecture

The isolated runtime initializes 32 logical components
across eight layers and two defensive formations:

- Chakravyuham: primary.
- Chakrashakata: secondary.

Each formation contains active and standby components
for every layer.

The implemented demonstration targets Layer 1.
The remaining logical layers are represented in the component
inventory and are not thereby operationally implemented.

## Recovery lifecycle

A single supported recovery scenario executes:

1. Synthetic compromise injection.
2. ASLFR failover and logical standby promotion.
3. Fencing of the affected component.
4. Durable ACRR remediation preparation.
5. Simulated quarantine and containment validation.
6. Synthetic forensic evidence preservation.
7. Simulated approved configuration restoration.
8. Six-category authenticated laboratory assessment.
9. Signed laboratory approval.
10. Simulated reintegration.
11. Persistent terminal event and result recording.

Failed assessment prevents approval and reintegration.

## Operational trust boundary

Successful laboratory reintegration produces a healthy
simulated standby resource.

The durable affected component remains FENCED, with
configuration trust unverified. The durable operational
remediation record remains PREPARED.

Detached laboratory lifecycle snapshots do not advance
the operational remediation journal.

Separate Ed25519 laboratory verifier and approval identities
are used. Their credentials and findings demonstrate
simulation-level authentication and logical role separation.

They do not establish organizational independence,
independent human approval, actual credential rotation,
malware removal or operational security certification.

## Supported scenarios

Each scenario supports both defensive formations.

| Scenario | Expected outcome |
|---|---|
| Successful laboratory recovery | COMPLETED |
| Failed security verification | BLOCKED |
| Standby unavailable | BLOCKED |
| CADR successful rotation | COMPLETED |
| CADR policy rejection | BLOCKED |
| CADR health-check failure | BLOCKED |

A BLOCKED result is expected for deliberately negative
scenarios and demonstrates the relevant laboratory restriction.

CADR executes existing logical rotation mechanisms using
synthetic strategies and policy constraints.

No real firewall or network enforcement is performed.

## Launching the demonstration

Use one terminal in the project repository.

    cd /home/kali/VYURAX
    source venv/bin/activate
    python -B -m backend.app.demo_app

The supported launcher binds to 127.0.0.1:8001 using one
worker with proxy header interpretation disabled.

Open Firefox and visit:

http://127.0.0.1:8001/demo

The launcher displays the path to the independently
generated demonstration API key file.

Open that file locally, copy its contents and use the
dashboard Connect control.

Do not publish, share, commit or capture the key value.

The original monitoring server is not required.
Its application and permanent database are separate.

## Demonstration procedure

1. Connect using the current demonstration API key.
2. Verify 32 components, two formations and eight layers.
3. Select the desired formation and scenario.
4. Click Simulate Compromise once.
5. Inspect the backend outcome and execution timeline.
6. Review the simulated resource status separately from
   the durable component-manager status.
7. Click Reset Laboratory Session before the next scenario.
8. Use Previous sessions and Load History to inspect results.

Stop the server with Ctrl+C when finished.

## Session isolation and evidence

Independent demonstration sessions are maintained beneath:

    ~/.local/share/vyurax-demo/

The permanent monitoring API key and permanent runtime
database are not reused.

Reset creates a fresh logical runtime and preserves the
previous session journal and database.

Historical journal access is read-only through the
supported historical reader.

To inspect a historical session:

    python -B -m backend.app.demo_history SESSION_ID

Replace SESSION_ID with an actual demonstration session ID.

A server restart establishes a new runtime and credential.
Previous results remain accessible through historical readback.
Interrupted execution is not automatically resumed.

Browser history is scoped to sessions archived by the
current controller process.

## HTTP interface

- GET /demo
- GET /demo.js
- GET /api/v1/demo/state
- GET /api/v1/demo/events
- GET /api/v1/demo/history
- POST /api/v1/demo/start
- POST /api/v1/demo/reset

API routes require the demonstration credential through
the X-API-Key header.

The application applies localhost request restrictions,
host and origin validation, strict scenario payload
validation, duplicate authentication-header rejection,
and no-store response controls.

The ordinary monitoring application remains unchanged.

## Observed browser performance

These measurements were obtained during the accepted
single-terminal Firefox demonstration.

| Scenario | Primary ms | Secondary ms |
|---|---:|---:|
| Successful recovery | 512.882 | 226.212 |
| Failed verification | 211.167 | 101.002 |
| Standby unavailable | 32.697 | 18.469 |
| CADR rotation | 10.727 | 10.286 |
| CADR policy rejection | 13.800 | 7.162 |
| CADR health rollback | 6.330 | 5.975 |

Mean of the two successful laboratory recovery observations:
369.547 milliseconds.

These are individual observed execution measurements,
not statistically representative latency benchmarks,
production performance guarantees or real incident
response measurements.

## Validation and limitations

D9 established:

- Actual localhost HTTP operation.
- All 12 supported formation/scenario combinations.
- HTTP and persistent journal agreement.
- Session reset and prior result preservation.
- Actual server restart and new credential isolation.
- Historical readback after restart.
- User-confirmed Firefox responsive layout and reconnection.

Visual acceptance was manual rather than independently
automated browser testing.

Local persistent journals are not cryptographically
tamper-evident audit storage.

The demonstration does not establish production readiness,
operational security-tool execution, actual laboratory
network isolation or operational trust restoration.

Phase 5 and Layer 2 implementation remain outside the
authorized demonstration scope.
