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

from backend.app.core.layer7_monitoring import (
    Layer7MonitoringReader,
    EXPECTED_COMPONENT_IDS,
)

from backend.app.core import layer7_monitoring as M
ROOT = Path(__file__).resolve().parents[1]
PATH = "/api/v1/monitoring/layer7"


def now():
    return datetime.now(timezone.utc)


def registry():
    result = {}

    for formation in F:
        prefix = f"L7-{formation.value.upper()}"

        active = SecurityComponent(
            component_id=prefix+"-ACTIVE",
            layer_id=7,
            formation=formation,
            function="privileged_infrastructure_reference",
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

    return Layer7MonitoringReader(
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
        "live_privileged_infrastructure_verified",
        "operational_execution_authorized",
        "operationally_authorized",
        "automatic_recovery_authorized",
        "automatic_rotation_authorized",
        "automatic_remediation_authorized",
        "privileged_access_granted",
        "privileged_policy_enforced",
        "live_infrastructure_collection_verified",
        "source_provenance_authenticated",
        "trust_restoration_authorized",
        "production_readiness_established",
        "live_configuration_integrity_verified", "live_privileged_operation_collection_verified", "administrative_command_executed",
        "management_plane_trust_authenticated", "durable_privileged_event_deduplication_established", "infrastructure_component_binding_authenticated",
        "infrastructure_collector_configured",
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

    key = "L7-PRIMARY-STANDBY"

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

    active = "L7-PRIMARY-ACTIVE"
    standby = "L7-PRIMARY-STANDBY"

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
        ("component_id", "L7-SECONDARY-ACTIVE"),
    ],
)
def test_component_scope_conflict(field, value):
    mapping = registry()
    key = "L7-PRIMARY-ACTIVE"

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

    result = Layer7MonitoringReader(Broken()).snapshot()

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

            before = service.get_layer7()

            status, headers, body = await request(
                app,
                PATH,
                headers=((b"x-api-key", b"synthetic-test-key"),),
            )

            assert status == 200
            assert headers["cache-control"] == "no-store"

            payload = json.loads(body)

            restricted(payload)

            assert payload["layer_id"] == 7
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

    assert html.count('id="layer7MonitoringPanel"') == 1
    assert html.count('["layer7", renderLayer7]') == 1

    assert (
        "function clearProtectedMonitoring(message) {\n"
        "    clearLayer3Monitoring(message);\n"
        "    clearLayer4Monitoring(message);\n"
        "    clearLayer5Monitoring(message);\n"
        "    clearLayer6Monitoring(message);\n"
        "    clearLayer7Monitoring(message);"
    ) in html


def test_dashboard_renderer_node():
    html = (ROOT/"frontend/index.html").read_text()

    script = html.split(
        "// BEGIN LAYER7 MONITORING", 1
    )[1].split(
        "// END LAYER7 MONITORING", 1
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
renderLayer7(sample);

assert.equal($("layer7ComponentRows").children.length, 4);
assert.equal($("layer7CapabilityRows").children.length, 11);
assert.equal($("layer7AssessmentRows").children.length, 11);

assert.ok(
    $("layer7MonitoringStatus").textContent.includes(
        "Verified live capabilities: 0"
    )
);

clearLayer7Monitoring("Authentication failed.");

assert.equal($("layer7ComponentRows").children.length, 0);
assert.equal($("layer7CapabilityRows").children.length, 0);
assert.equal($("layer7AssessmentRows").children.length, 0);

const invalid = structuredClone(sample);
invalid.operational_execution_authorized = true;

assert.throws(() => renderLayer7(invalid));
assert.equal($("layer7ComponentRows").children.length, 0);

const stale = structuredClone(sample);
stale.collected_at = new Date(Date.now()-301000).toISOString();

assert.throws(() => renderLayer7(stale));
assert.equal($("layer7AssessmentRows").children.length, 0);

const duplicate = structuredClone(sample);
duplicate.assessments[1].domain = duplicate.assessments[0].domain;

assert.throws(() => renderLayer7(duplicate));
assert.equal($("layer7ComponentRows").children.length, 0);

renderLayer7(sample);

assert.equal($("layer7AssessmentRows").children.length, 11);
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


from backend.app.core.layer7_configuration_integrity import ConfigurationAssessment, ConfigurationOutcome
from backend.app.core.layer7_infrastructure_inventory import InfrastructureInventory
from backend.app.core.layer7_threat_classification import ThreatAssessment, ThreatOutcome
from backend.app.core.layer7_operation_events import EventBatchAssessment, EventOutcome
from backend.app.core.layer7_account_references import AccountAssessment, AccountOutcome
from backend.app.core.layer7_privileged_policy import PolicyAssessment, PolicyOutcome
from backend.app.core.layer7_session_references import SessionAssessment, SessionOutcome
from backend.app.core.layer7_management_boundary import BoundaryAssessment, BoundaryOutcome


@pytest.mark.parametrize("age,state", [(0,"OFFLINE_REFERENCE"),(299,"OFFLINE_REFERENCE"),(300,"STALE"),(-1,"CONFLICTING")])
def test_inventory_projection(age,state):
    ts=now()
    item=InfrastructureInventory(1,ts-timedelta(seconds=age))
    row=reader(provider=lambda:(item,)).snapshot(ts)["assessments"][0]
    assert row["state"]==state
    assert set(row)=={"domain","state","reported_outcome","assessed_at","operational_evidence_authenticated","operational_execution_authorized"}
    assert "assets" not in json.dumps(row)


@pytest.mark.parametrize("outcome,state", [(ConfigurationOutcome.MATCH_REPORTED,"OFFLINE_REFERENCE"),(ConfigurationOutcome.DRIFT_REPORTED,"OFFLINE_REFERENCE"),(ConfigurationOutcome.UNKNOWN,"UNKNOWN"),(ConfigurationOutcome.UNAVAILABLE,"UNAVAILABLE"),(ConfigurationOutcome.REJECTED,"OFFLINE_REFERENCE")])
def test_configuration_projection(outcome,state):
    ts=now(); item=ConfigurationAssessment(outcome,ts)
    row=next(r for r in reader(provider=lambda:(item,)).snapshot(ts)["assessments"] if r["domain"]=="CONFIGURATION")
    assert row["state"]==state
    assert row["reported_outcome"]==(outcome.value if state=="OFFLINE_REFERENCE" else None)


@pytest.mark.parametrize("cls,outcome,domain", [(ThreatAssessment,ThreatOutcome.UNKNOWN,"INFRASTRUCTURE_THREATS"),(EventBatchAssessment,EventOutcome.UNKNOWN,"SECURITY_EVENTS"),(AccountAssessment,AccountOutcome.UNKNOWN,"ACCOUNT"),(PolicyAssessment,PolicyOutcome.UNKNOWN,"PRIVILEGED_POLICY"),(SessionAssessment,SessionOutcome.UNKNOWN,"SESSION"),(BoundaryAssessment,BoundaryOutcome.UNKNOWN,"MANAGEMENT_BOUNDARY")])
def test_unknown_typed_reference(cls,outcome,domain):
    ts=now(); item=cls(outcome,ts)
    row=next(r for r in reader(provider=lambda:(item,)).snapshot(ts)["assessments"] if r["domain"]==domain)
    assert row["state"]=="UNKNOWN"


def test_duplicate_reference_conflicting():
    ts=now(); item=InfrastructureInventory(1,ts)
    assert reader(provider=lambda:(item,item)).snapshot(ts)["assessments"][0]["state"]=="CONFLICTING"


def test_foreign_layer_assessment_rejected():
    from backend.app.core.layer6_data_inventory import DataInventory
    ts=now()
    # A different layer's exact type must never be interpreted as Layer 7 evidence.
    foreign=object.__new__(DataInventory)
    assert all(r["state"]=="UNAVAILABLE" for r in reader(provider=lambda:(foreign,)).snapshot(ts)["assessments"])


def test_foreign_layer_components_not_collected():
    mapping=registry(); item=next(iter(mapping.values()))
    foreign=replace(item,component_id=item.component_id.replace("L7-","L6-"),layer_id=6)
    mapping[foreign.component_id]=foreign
    assert reader(mapping).snapshot()["component_inventory"]["reported_count"]==4


def test_modified_nonoperational_boundary_rejected():
    ts=now(); item=ConfigurationAssessment(ConfigurationOutcome.MATCH_REPORTED,ts)
    object.__setattr__(item,"operational_execution_authorized",True)
    row=next(r for r in reader(provider=lambda:(item,)).snapshot(ts)["assessments"] if r["domain"]=="CONFIGURATION")
    assert row["state"]=="CONFLICTING"


@pytest.mark.parametrize('mode,expected', [('normal','NO_RECOGNIZED_INDICATORS'),('denied','ADVISORY_INDICATORS'),('foreign-source','REJECTED')])
def test_cross_domain_threat_projection(mode,expected):
    from test_layer7_threat_classification import fixture_threat
    from backend.app.core.layer7_threat_classification import classify_privileged_threat
    args=fixture_threat()
    if mode=='denied':
        args['policy']=replace(args['policy'],rules=())
    elif mode=='foreign-source':
        args['expected_source_reference']='other-source'
    result=classify_privileged_threat(**args)
    payload=reader(provider=lambda:(result,)).snapshot(args['evaluated_at'])
    row=next(r for r in payload['assessments'] if r['domain']=='INFRASTRUCTURE_THREATS')
    assert row['state']=='OFFLINE_REFERENCE' and row['reported_outcome']==expected
    assert 'indicators' not in row and 'request' not in row and 'event_sha256' not in row
    restricted(payload)
