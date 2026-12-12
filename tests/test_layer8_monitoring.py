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

from backend.app.core.layer8_monitoring import (
    Layer8MonitoringReader,
    EXPECTED_COMPONENT_IDS,
)

from backend.app.core import layer8_monitoring as M
ROOT = Path(__file__).resolve().parents[1]
PATH = "/api/v1/monitoring/layer8"


def now():
    return datetime.now(timezone.utc)


def registry():
    result = {}

    for formation in F:
        prefix = f"L8-{formation.value.upper()}"

        active = SecurityComponent(
            component_id=prefix+"-ACTIVE",
            layer_id=8,
            formation=formation,
            function="critical_asset_reference",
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

    return Layer8MonitoringReader(
        manager,
        reference_provider=provider,
    )


def restricted(payload):
    assert payload["read_only"] is True
    assert payload["reference_only"] is True
    assert payload["snapshot_atomic"] is False
    assert payload["source_freshness_verified"] is False
    assert payload["backup_executed"] is False
    assert payload["human_review_required"] is True
    assert payload["verified_live_capabilities"] == 0

    for name in (
        "operational_evidence_authenticated",
        "live_asset_protection_verified",
        "operational_execution_authorized",
        "operationally_authorized",
        "automatic_recovery_authorized",
        "automatic_rotation_authorized",
        "automatic_remediation_authorized",
        "asset_access_granted",
        "asset_policy_enforced",
        "live_critical_asset_collection_verified",
        "source_provenance_authenticated",
        "trust_restoration_authorized",
        "production_readiness_established",
        "live_configuration_integrity_verified", "live_asset_event_collection_verified", "restoration_executed",
        "dependency_trust_authenticated", "durable_asset_event_deduplication_established", "asset_component_binding_authenticated",
        "asset_collector_configured",
    ):
        assert payload[name] is False


def test_default_runtime_reference_boundary():
    payload = reader().snapshot()

    restricted(payload)

    assert payload["reference_provider_configured"] is False
    assert len(payload["reference_capabilities"]) == 11
    assert len(payload["assessments"]) == 11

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

    key = "L8-PRIMARY-STANDBY"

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

    active = "L8-PRIMARY-ACTIVE"
    standby = "L8-PRIMARY-STANDBY"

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
        ("component_id", "L8-SECONDARY-ACTIVE"),
    ],
)
def test_component_scope_conflict(field, value):
    mapping = registry()
    key = "L8-PRIMARY-ACTIVE"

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

    result = Layer8MonitoringReader(Broken()).snapshot()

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
    from backend.app.main import create_app
    app = create_app(
        monitoring_api_key="synthetic-test-key"
    )

    status, response_headers, _ = run_request(
        app, PATH, headers=headers
    )

    assert status == 401
    assert response_headers["cache-control"] == "no-store"


def test_api_unconfigured_service():
    from backend.app.main import create_app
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
    from backend.app.main import create_app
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
    from backend.app.runtime import create_runtime_app
    database = tmp_path/"isolated-monitoring.sqlite3"

    async def scenario():
        app = create_runtime_app(
            database_path=database,
            event_shared_secret=b"r"*32,
            monitoring_api_key="synthetic-test-key",
        )

        async with app.router.lifespan_context(app):
            service = app.state.monitoring_service

            before = service.get_layer8()

            status, headers, body = await request(
                app,
                PATH,
                headers=((b"x-api-key", b"synthetic-test-key"),),
            )

            assert status == 200
            assert headers["cache-control"] == "no-store"

            payload = json.loads(body)

            restricted(payload)

            assert payload["layer_id"] == 8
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
                "/api/v1/monitoring/layer4",
                "/api/v1/monitoring/layer5",
                "/api/v1/monitoring/layer6",
                "/api/v1/monitoring/layer7",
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

    assert html.count('id="layer8MonitoringPanel"') == 1
    assert html.count('["layer8", renderLayer8]') == 1

    assert (
        "function clearProtectedMonitoring(message) {\n"
        "    clearLayer3Monitoring(message);\n"
        "    clearLayer4Monitoring(message);\n"
        "    clearLayer5Monitoring(message);\n"
        "    clearLayer6Monitoring(message);\n"
        "    clearLayer7Monitoring(message);\n"
        "    clearLayer8Monitoring(message);"
    ) in html


def test_dashboard_renderer_node():
    html = (ROOT/"frontend/index.html").read_text()

    script = html.split(
        "// BEGIN LAYER8 MONITORING", 1
    )[1].split(
        "// END LAYER8 MONITORING", 1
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
renderLayer8(sample);

assert.equal($("layer8ComponentRows").children.length, 4);
assert.equal($("layer8CapabilityRows").children.length, 11);
assert.equal($("layer8AssessmentRows").children.length, 11);

assert.ok(
    $("layer8MonitoringStatus").textContent.includes(
        "Verified live capabilities: 0"
    )
);

clearLayer8Monitoring("Authentication failed.");

assert.equal($("layer8ComponentRows").children.length, 0);
assert.equal($("layer8CapabilityRows").children.length, 0);
assert.equal($("layer8AssessmentRows").children.length, 0);

const invalid = structuredClone(sample);
invalid.operational_execution_authorized = true;

assert.throws(() => renderLayer8(invalid));
assert.equal($("layer8ComponentRows").children.length, 0);

const stale = structuredClone(sample);
stale.collected_at = new Date(Date.now()-301000).toISOString();

assert.throws(() => renderLayer8(stale));
assert.equal($("layer8AssessmentRows").children.length, 0);

const duplicate = structuredClone(sample);
duplicate.assessments[1].domain = duplicate.assessments[0].domain;

assert.throws(() => renderLayer8(duplicate));
assert.equal($("layer8ComponentRows").children.length, 0);

renderLayer8(sample);

assert.equal($("layer8AssessmentRows").children.length, 11);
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



from backend.app.core.layer8_threat_classification import classify_asset_threat
from test_layer8_threat_classification import fixture_threat, NOW
from backend.app.core.layer8_critical_asset_inventory import CriticalAssetInventory

@pytest.mark.parametrize('mode,state', [('clean','OFFLINE_REFERENCE'),('denied','OFFLINE_REFERENCE'),('unknown','UNKNOWN'),('unavailable','UNAVAILABLE'),('stale','STALE'),('future','CONFLICTING'),('duplicate','CONFLICTING'),('tampered','CONFLICTING')])
def test_threat_reference_projection(mode,state):
    from backend.app.core.layer8_asset_events import Availability
    data=fixture_threat()
    if mode=='denied': data['policy']=replace(data['policy'],rules=())
    if mode=='unknown': data['entries']=()
    if mode=='unavailable': data['event_availability']=Availability.UNAVAILABLE
    result=classify_asset_threat(**data)
    stamp=NOW-timedelta(seconds=300) if mode=='stale' else NOW+timedelta(seconds=1) if mode=='future' else NOW
    if mode=='tampered': object.__setattr__(result,'operational_execution_authorized',True)
    refs=((result,stamp),)* (2 if mode=='duplicate' else 1)
    payload=reader(provider=lambda:refs).snapshot(NOW)
    row=next(r for r in payload['assessments'] if r['domain']=='ASSET_THREATS')
    assert row['state']==state
    assert row['source_freshness_verified'] is False
    restricted(payload)


def test_inventory_projection():
    inventory=CriticalAssetInventory(())
    payload=reader(provider=lambda:((inventory,NOW),)).snapshot(NOW)
    assert payload['assessments'][0]['reported_outcome']=='INVENTORY_REPORTED'
    assert payload['assessments'][0]['operational_evidence_authenticated'] is False

@pytest.mark.parametrize('cls,enum,domain', [(M.PolicyAssessment,M.PolicyState,'ASSET_POLICY'),(M.IntegrityAssessment,M.IntegrityState,'ASSET_INTEGRITY'),(M.DependencyAssessment,M.DependencyState,'DEPENDENCY_BOUNDARY'),(M.ContinuityAssessment,M.ContinuityState,'CONTINUITY'),(M.BackupAssessment,M.BackupState,'BACKUP_READINESS'),(M.EventBatch,M.EventState,'SECURITY_EVENTS')])
def test_typed_unknown_projection(cls,enum,domain):
    payload=reader(provider=lambda:((cls(enum.UNKNOWN),NOW),)).snapshot(NOW)
    row=next(r for r in payload['assessments'] if r['domain']==domain)
    assert row['state']=='UNKNOWN' and row['reported_outcome'] is None


def test_timed_assessment_timestamp_mismatch():
    from backend.app.core.layer8_aslfr_integration import RecoveryReason
    assessment=M.Layer8RecoveryAssessment(M.RecoveryOutcome.UNKNOWN,RecoveryReason.HEALTH_UNKNOWN,NOW)
    payload=reader(provider=lambda:((assessment,NOW-timedelta(seconds=1)),)).snapshot(NOW)
    assert next(r for r in payload['assessments'] if r['domain']=='ASLFR')['state']=='CONFLICTING'


def test_non_assessment_type_rejected():
    from backend.app.core.layer8_threat_classification import ThreatOutcome
    # A bare enum must never become an accepted Layer 8 assessment.
    payload=reader(provider=lambda:((ThreatOutcome.UNKNOWN,NOW),)).snapshot(NOW)
    assert all(r['state']=='UNAVAILABLE' for r in payload['assessments'])
