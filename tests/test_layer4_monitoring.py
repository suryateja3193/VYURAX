import asyncio
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import runpy
import subprocess
from types import SimpleNamespace

import pytest

from backend.app.core.component_manager import (
    SecurityComponent,
    Formation as F,
    ComponentRole as CR,
    ComponentStatus as CS,
)

from backend.app.core.layer4_monitoring import (
    Layer4MonitoringReader,
    EXPECTED_COMPONENT_IDS,
)

from backend.app.core import layer4_monitoring as M
from backend.app.core.layer4_endpoint_telemetry import NormalizedTelemetry, TelemetryOutcome, TelemetryReason
from backend.app.core.layer4_process_monitoring import ProcessAssessment, ProcessOutcome, ProcessReason
from backend.app.core.layer4_file_integrity import FileIntegrityAssessment, IntegrityOutcome, IntegrityReason
from backend.app.core.layer4_workload_isolation import WorkloadIsolationAssessment, IsolationOutcome, IsolationReason
from backend.app.core.layer4_endpoint_protection import EndpointProtectionAssessment, ProtectionOutcome, ProtectionReason
from backend.app.core.layer4_endpoint_events import EndpointEventResult, EventOutcome, EventReason
from backend.app.core.layer4_endpoint_threats import EndpointThreatAssessment, ThreatStatus, ThreatReason
from backend.app.core.layer4_aslfr_integration import Layer4RecoveryAssessment, RecoveryOutcome, RecoveryReason
from backend.app.core.layer4_cadr_integration import Layer4RotationAssessment, RotationOutcome, RotationReason
from backend.app.core.layer4_acrr_integration import Layer4RemediationAssessment, RemediationOutcome, RemediationReason
from backend.app.core.layer4_endpoint_telemetry import TelemetryAvailability
from backend.app.main import create_app
from backend.app.runtime import create_runtime_app


ROOT = Path(__file__).resolve().parents[1]
PATH = "/api/v1/monitoring/layer4"


def now():
    return datetime.now(timezone.utc)


def registry():
    result = {}

    for formation in F:
        prefix = f"L4-{formation.value.upper()}"

        active = SecurityComponent(
            component_id=prefix+"-ACTIVE",
            layer_id=4,
            formation=formation,
            function="endpoint_workload_reference",
            role=CR.ACTIVE,
            status=CS.HEALTHY,
            config_verified=True,
        )

        standby = replace(
            active,
            component_id=prefix+"-STANDBY",
            role=CR.STANDBY,
            standby_for=active.component_id,
        )

        result[active.component_id] = active
        result[standby.component_id] = standby

    return result


def reader(mapping=None, provider=None):
    manager = SimpleNamespace(
        components=registry() if mapping is None else mapping
    )

    return Layer4MonitoringReader(
        manager,
        reference_provider=provider,
    )


def restricted(payload):
    assert payload["read_only"] is True
    assert payload["reference_only"] is True
    assert payload["snapshot_atomic"] is False
    assert payload["human_review_required"] is True
    assert payload["verified_live_capabilities"] == 0

    for name in (
        "operational_evidence_authenticated",
        "live_endpoint_enforcement_verified",
        "operational_execution_authorized",
        "operationally_authorized",
        "automatic_recovery_authorized",
        "automatic_rotation_authorized",
        "automatic_remediation_authorized",
        "host_quarantine_authorized",
        "process_termination_authorized",
        "filesystem_mutation_authorized",
        "workload_isolation_authorized",
        "trust_restoration_authorized",
        "production_readiness_established",
        "endpoint_agent_configured",
    ):
        assert payload[name] is False


def test_default_runtime_reference_boundary():
    payload = reader().snapshot()

    restricted(payload)

    assert payload["reference_provider_configured"] is False
    assert len(payload["reference_capabilities"]) == 11
    assert len(payload["assessments"]) == 10

    assert all(
        item["state"] == "UNKNOWN"
        for item in payload["assessments"]
    )

    assert (
        payload["component_inventory"]["state"]
        == "RUNTIME_REPORTED"
    )


def test_complete_component_inventory():
    payload = reader().snapshot()
    inventory = payload["component_inventory"]

    assert inventory["reported_count"] == 4
    assert inventory["missing_component_ids"] == []

    assert {
        item["component_id"]
        for item in inventory["components"]
    } == EXPECTED_COMPONENT_IDS

    assert inventory["operational_health_verified"] is False
    assert inventory["evidence_freshness_verified"] is False


@pytest.mark.parametrize("component_id", sorted(EXPECTED_COMPONENT_IDS))
def test_partial_inventory(component_id):
    mapping = registry()
    del mapping[component_id]

    inventory = reader(mapping).snapshot()["component_inventory"]

    assert inventory["state"] == "PARTIAL"
    assert inventory["reported_count"] == 3
    assert inventory["missing_component_ids"] == [component_id]


def test_missing_inventory_is_unknown():
    inventory = reader({}).snapshot()["component_inventory"]

    assert inventory["state"] == "UNKNOWN"
    assert inventory["reported_count"] == 0


@pytest.mark.parametrize("invalid", [[], 1, True, "registry"])
def test_invalid_registry_is_unavailable(invalid):
    inventory = reader(invalid).snapshot()["component_inventory"]

    assert inventory["state"] == "UNAVAILABLE"
    assert inventory["reported_count"] == 0


def test_conflicting_roles():
    mapping = registry()

    key = "L4-PRIMARY-STANDBY"

    mapping[key] = replace(
        mapping[key],
        role=CR.ACTIVE,
        standby_for=None,
    )

    result = reader(mapping).snapshot()["component_inventory"]

    assert result["state"] == "CONFLICTING"
    assert result["components"] == []


def test_reversed_current_roles():
    mapping = registry()

    active = "L4-PRIMARY-ACTIVE"
    standby = "L4-PRIMARY-STANDBY"

    mapping[active] = replace(
        mapping[active],
        role=CR.STANDBY,
        standby_for=standby,
    )

    mapping[standby] = replace(
        mapping[standby],
        role=CR.ACTIVE,
        standby_for=None,
    )

    inventory = reader(mapping).snapshot()["component_inventory"]

    assert inventory["state"] == "RUNTIME_REPORTED"


@pytest.mark.parametrize(
    "field,value",
    [
        ("layer_id", 2),
        ("formation", F.SECONDARY),
        ("component_id", "L4-SECONDARY-ACTIVE"),
    ],
)
def test_component_scope_conflict(field, value):
    mapping = registry()
    key = "L4-PRIMARY-ACTIVE"

    mapping[key] = replace(
        mapping[key], **{field: value}
    )

    inventory = reader(mapping).snapshot()["component_inventory"]

    assert inventory["state"] == "CONFLICTING"
    assert inventory["components"] == []


def test_registry_read_does_not_modify_source():
    mapping = registry()
    before = {
        key: replace(item)
        for key, item in mapping.items()
    }

    first = reader(mapping).snapshot(now())

    assert mapping == before
    restricted(first)


def test_component_manager_failure_redacted():
    class Broken:
        @property
        def components(self):
            raise RuntimeError("synthetic confidential diagnostic")

    result = Layer4MonitoringReader(Broken()).snapshot()

    assert result["component_inventory"]["state"] == "UNAVAILABLE"
    assert "synthetic confidential diagnostic" not in json.dumps(result)


def test_invalid_provider_rejected():
    with pytest.raises(TypeError):
        reader(provider=42)


@pytest.mark.parametrize("invalid", [[], {}, True, (object(),)])
def test_invalid_reference_inventory(invalid):
    payload = reader(provider=lambda: invalid).snapshot()

    assert all(
        item["state"] == "UNAVAILABLE"
        for item in payload["assessments"]
    )

    restricted(payload)


def test_reference_provider_failure_redacted():
    def provider():
        raise RuntimeError("synthetic confidential provider value")

    payload = reader(provider=provider).snapshot()

    assert all(
        item["state"] == "UNAVAILABLE"
        for item in payload["assessments"]
    )

    assert "synthetic confidential provider value" not in json.dumps(payload)


def samples(timestamp):
    return (
        NormalizedTelemetry(TelemetryOutcome.SOURCE_UNKNOWN, TelemetryReason.SOURCE_UNKNOWN, TelemetryAvailability.UNKNOWN, 1, timestamp),
        ProcessAssessment(ProcessOutcome.UNKNOWN, ProcessReason.NO_PROCESS_OBSERVATIONS, 1, timestamp),
        FileIntegrityAssessment(IntegrityOutcome.UNKNOWN, IntegrityReason.NO_FILE_OBSERVATIONS, 1, timestamp),
        WorkloadIsolationAssessment(IsolationOutcome.UNKNOWN, IsolationReason.NO_OBSERVATION, 1, timestamp),
        EndpointProtectionAssessment(ProtectionOutcome.UNKNOWN, ProtectionReason.EVIDENCE_UNKNOWN, 1, timestamp),
        EndpointEventResult(EventOutcome.UNKNOWN, EventReason.NO_OBSERVATIONS, 1, timestamp),
        EndpointThreatAssessment(ThreatStatus.UNKNOWN, ThreatReason.DOMAIN_UNKNOWN, 1, timestamp),
        Layer4RecoveryAssessment(RecoveryOutcome.UNKNOWN, RecoveryReason.HEALTH_UNKNOWN, timestamp),
        Layer4RotationAssessment(RotationOutcome.UNKNOWN, RotationReason.HEALTH_UNKNOWN, timestamp),
        Layer4RemediationAssessment(RemediationOutcome.UNKNOWN, RemediationReason.JOURNAL_MISSING, timestamp),
    )


@pytest.mark.parametrize("index", range(10))
def test_reference_projection(index):
    timestamp = now()
    item = samples(timestamp)[index]
    result = reader(provider=lambda: (item,)).snapshot(timestamp)
    assert result["assessments"][index]["state"] == "UNKNOWN"
    assert all(row["state"] == "UNKNOWN" for row in result["assessments"])
    restricted(result)


@pytest.mark.parametrize("index", range(10))
@pytest.mark.parametrize("mode", ("stale", "future", "authority", "duplicate"))
def test_reference_rejection(index, mode):
    timestamp = now()
    item = samples(timestamp)[index]
    if mode == "stale":
        item = replace(item, evaluated_at=timestamp-timedelta(seconds=300))
    elif mode == "future":
        item = replace(item, evaluated_at=timestamp+timedelta(seconds=1))
    elif mode == "authority":
        object.__setattr__(item, "operational_execution_authorized", True)
    result = reader(provider=lambda: (item,item) if mode == "duplicate" else (item,)).snapshot(timestamp)
    assert result["assessments"][index]["state"] == ("STALE" if mode == "stale" else "CONFLICTING")
    assert result["assessments"][index]["reported_outcome"] is None


@pytest.mark.parametrize("index", range(10))
def test_unavailable_reference(index):
    timestamp = now()
    item = samples(timestamp)[index]
    typ, (_, _, field, enum, reasons) = type(item), (M.ASSESSMENT_TYPES[type(item)])
    if index == 0:
        item = replace(item, outcome=enum.SOURCE_UNAVAILABLE, reason=reasons.SOURCE_UNAVAILABLE, availability=TelemetryAvailability.UNAVAILABLE)
    else:
        reason = next(r for r in reasons if r.name in ("SOURCE_UNAVAILABLE", "EVIDENCE_UNAVAILABLE", "EVENT_UNAVAILABLE", "SNAPSHOT_UNAVAILABLE"))
        item = replace(item, **{field:enum.UNAVAILABLE,"reason":reason})
    assert reader(provider=lambda:(item,)).snapshot(timestamp)["assessments"][index]["state"] == "UNAVAILABLE"


def test_actual_threat_pipeline():
    h = runpy.run_path(str(Path(__file__).with_name("test_layer4_endpoint_threats.py")))
    data = h["fixture"]()
    result = h["run"](data, policy=replace(data["policy"], rules=()))
    assert result.status is ThreatStatus.INDICATORS_PRESENT
    payload = reader(provider=lambda:(result,)).snapshot(result.evaluated_at)
    row = payload["assessments"][6]
    assert row["state"] == "OFFLINE_REFERENCE" and row["reported_outcome"] == "INDICATORS_PRESENT"
    assert result.observation_sha256 not in json.dumps(payload)
    assert "controlled synthetic reference" not in json.dumps(payload)


def test_reviewable_recovery_projection():
    timestamp = now()
    item = Layer4RecoveryAssessment(RecoveryOutcome.REVIEWABLE_REFERENCE, RecoveryReason.REFERENCE_ONLY, timestamp,
        "L4-PRIMARY-ACTIVE", "L4-PRIMARY-STANDBY", 2, "a"*64, True)
    payload = reader(provider=lambda:(item,)).snapshot(timestamp)
    assert payload["assessments"][7]["reported_outcome"] == "REVIEWABLE_REFERENCE"
    assert "a"*64 not in json.dumps(payload)
    restricted(payload)


def test_concurrent_snapshots():
    monitoring = reader()
    timestamp = now()

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(
            lambda _: monitoring.snapshot(timestamp),
            range(16),
        ))

    assert all(item == results[0] for item in results)


def test_naive_collection_timestamp():
    with pytest.raises(ValueError):
        reader().snapshot(now().replace(tzinfo=None))


async def request(app, path, method="GET", headers=()):
    messages = []
    received = False

    async def receive():
        nonlocal received

        if not received:
            received = True

            return {
                "type": "http.request",
                "body": b"",
                "more_body": False,
            }

        await asyncio.Future()

    async def send(message):
        messages.append(message)

    await app(
        {
            "type": "http",
            "asgi": {"version": "3.0", "spec_version": "2.4"},
            "http_version": "1.1",
            "method": method,
            "scheme": "http",
            "path": path,
            "raw_path": path.encode(),
            "query_string": b"",
            "root_path": "",
            "headers": list(headers),
            "client": ("127.0.0.1", 12345),
            "server": ("127.0.0.1", 8000),
        },
        receive,
        send,
    )

    start = next(
        item for item in messages
        if item["type"] == "http.response.start"
    )

    body = b"".join(
        item.get("body", b"")
        for item in messages
        if item["type"] == "http.response.body"
    )

    response_headers = {
        key.decode().lower(): value.decode()
        for key, value in start["headers"]
    }

    return start["status"], response_headers, body


def run_request(app, *args, **kwargs):
    return asyncio.run(
        asyncio.wait_for(
            request(app, *args, **kwargs),
            timeout=15,
        )
    )


@pytest.mark.parametrize(
    "headers",
    [
        (),
        ((b"x-api-key", b"incorrect"),),
        (
            (b"x-api-key", b"synthetic-test-key"),
            (b"x-api-key", b"synthetic-test-key"),
        ),
    ],
)
def test_api_rejects_unauthorized_requests(headers):
    app = create_app(
        monitoring_api_key="synthetic-test-key"
    )

    status, response_headers, _ = run_request(
        app, PATH, headers=headers
    )

    assert status == 401
    assert response_headers["cache-control"] == "no-store"


def test_api_unconfigured_service():
    app = create_app(
        monitoring_api_key="synthetic-test-key"
    )

    status, headers, _ = run_request(
        app,
        PATH,
        headers=((b"x-api-key", b"synthetic-test-key"),),
    )

    assert status == 503
    assert headers["cache-control"] == "no-store"


@pytest.mark.parametrize(
    "method", ["POST", "PUT", "PATCH", "DELETE"]
)
def test_api_disallows_mutating_methods(method):
    app = create_app(
        monitoring_api_key="synthetic-test-key"
    )

    status, _, _ = run_request(
        app,
        PATH,
        method=method,
        headers=((b"x-api-key", b"synthetic-test-key"),),
    )

    assert status == 405


def test_api_runtime_end_to_end(tmp_path):
    database = tmp_path/"isolated-monitoring.sqlite3"

    async def scenario():
        app = create_runtime_app(
            database_path=database,
            event_shared_secret=b"r"*32,
            monitoring_api_key="synthetic-test-key",
        )

        async with app.router.lifespan_context(app):
            service = app.state.monitoring_service

            before = service.get_layer4()

            status, headers, body = await request(
                app,
                PATH,
                headers=((b"x-api-key", b"synthetic-test-key"),),
            )

            assert status == 200
            assert headers["cache-control"] == "no-store"

            payload = json.loads(body)

            restricted(payload)

            assert payload["layer_id"] == 4
            assert payload["component_inventory"]["reported_count"] == 4
            assert payload["reference_provider_configured"] is False

            assert payload["component_inventory"] == (
                before["component_inventory"]
            )

            assert b"synthetic-test-key" not in body

            for path in (
                "/api/v1/monitoring/layer1",
                "/api/v1/monitoring/layer2",
                "/api/v1/monitoring/layer3",
            ):
                code, _, _ = await request(
                    app,
                    path,
                    headers=((b"x-api-key", b"synthetic-test-key"),),
                )

                assert code == 200

    asyncio.run(asyncio.wait_for(scenario(), timeout=30))


def test_dashboard_authenticated_integration():
    html = (ROOT/"frontend/index.html").read_text()

    assert html.count('id="layer4MonitoringPanel"') == 1
    assert html.count('["layer4", renderLayer4]') == 1

    assert (
        "function clearProtectedMonitoring(message) {\n"
        "    clearLayer3Monitoring(message);\n"
        "    clearLayer4Monitoring(message);"
    ) in html


def test_dashboard_renderer_node():
    html = (ROOT/"frontend/index.html").read_text()

    script = html.split(
        "// BEGIN LAYER4 MONITORING", 1
    )[1].split(
        "// END LAYER4 MONITORING", 1
    )[0]

    sample = reader().snapshot()

    harness = """
const assert = require("node:assert/strict");
const nodes = new Map();

function element() {
    return {
        textContent: "",
        children: [],
        replaceChildren() { this.children = []; },
        appendChild(item) { this.children.push(item); }
    };
}

function $(id) {
    if (!nodes.has(id)) nodes.set(id, element());
    return nodes.get(id);
}

const document = {
    createElement() { return element(); }
};
"""

    checks = """
renderLayer4(sample);

assert.equal($("layer4ComponentRows").children.length, 4);
assert.equal($("layer4CapabilityRows").children.length, 11);
assert.equal($("layer4AssessmentRows").children.length, 10);

assert.ok(
    $("layer4MonitoringStatus").textContent.includes(
        "Verified live capabilities: 0"
    )
);

clearLayer4Monitoring("Authentication failed.");

assert.equal($("layer4ComponentRows").children.length, 0);
assert.equal($("layer4CapabilityRows").children.length, 0);
assert.equal($("layer4AssessmentRows").children.length, 0);

const invalid = structuredClone(sample);
invalid.operational_execution_authorized = true;

assert.throws(() => renderLayer4(invalid));
assert.equal($("layer4ComponentRows").children.length, 0);

const stale = structuredClone(sample);
stale.collected_at = new Date(Date.now()-301000).toISOString();

assert.throws(() => renderLayer4(stale));
assert.equal($("layer4AssessmentRows").children.length, 0);

const duplicate = structuredClone(sample);
duplicate.assessments[1].domain = duplicate.assessments[0].domain;

assert.throws(() => renderLayer4(duplicate));
assert.equal($("layer4ComponentRows").children.length, 0);

renderLayer4(sample);

assert.equal($("layer4AssessmentRows").children.length, 10);
"""

    subprocess.run(
        ["node", "-"],
        input=(
            harness + script
            + "\nconst sample = "
            + json.dumps(sample)
            + ";\n" + checks
        ),
        text=True,
        check=True,
        timeout=20,
    )
