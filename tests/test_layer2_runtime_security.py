"""Layer 2 authenticated API-to-dashboard security regression.

All application instances are isolated in-process instances.
Synthetic credentials are used exclusively.
No operational defensive actions are performed.
"""

import json
import secrets

from dataclasses import replace
from types import SimpleNamespace

import pytest

from fastapi.testclient import TestClient

from backend.app.main import create_app

from backend.app.core.component_manager import (
    ComponentManager,
    ComponentStatus,
)

from backend.app.core.monitoring_service import (
    MonitoringService,
)

from test_layer2_monitoring import components, denied
from test_layer2_dashboard import execute


ENDPOINT = "/api/v1/monitoring/layer2"

AUTHORITY_FIELDS = (
    "operational_execution_authorized",
    "operational_evidence_authenticated",
    "operational_readiness_verified",
    "live_runtime_verified",
    "live_segmentation_verified",
    "production_readiness_established",
    "automatic_failover_authorized",
    "automatic_rotation_authorized",
    "automatic_remediation_authorized",
    "quarantine_release_authorized",
    "trust_restoration_authorized",
    "firewall_mutation_authorized",
    "independent_evidence_validation",
    "telemetry_live_verified",
    "event_delivery_live_verified",
)

CAPABILITIES = (
    "COMPONENT_INVENTORY",
    "FORMATION_STATUS",
    "NETWORK_SEGMENTATION",
    "SECURITY_POLICY",
    "SECURITY_TELEMETRY",
    "SECURITY_EVENTS",
    "ASLFR",
    "CADR",
    "ACRR",
)


def build_application(mapping=None):
    if mapping is None:
        mapping = components()

    manager = ComponentManager()

    manager.register_many(tuple(
        replace(item, component_generation=0)
        for item in mapping.values()
    ))

    service = MonitoringService(
        component_manager=manager,
        aslfr_engine=None,
        rotation_coordinator=SimpleNamespace(
            get_all_states=lambda: {},
        ),
        cadr_engine=SimpleNamespace(
            get_monitoring_snapshot=lambda: {},
        ),
        integration_engine=None,
    )

    key = secrets.token_hex(32)

    app = create_app(
        monitoring_service=service,
        monitoring_api_key=key,
    )

    operations = app.openapi()["paths"][ENDPOINT]
    assert "get" in operations

    return app, key, manager, service


@pytest.fixture
def application():
    return build_application()


def authenticated_payload(application):
    app, key, _, _ = application

    with TestClient(app) as client:
        response = client.get(
            ENDPOINT, headers={"X-API-Key": key}
        )

    assert response.status_code == 200
    assert key not in response.text
    payload = response.json()
    denied(payload)

    return payload


def test_complete_authenticated_api_dashboard_chain(application):
    payload = authenticated_payload(application)

    execute(payload, r"""
renderLayer2(fixture);

assert.equal($("layer2Components").textContent, "4 / 4");
assert.equal($("layer2Zones").textContent, "12");
assert.equal($("layer2Deny").textContent, "144");
assert.equal($("layer2Verified").textContent, "0");

assert.equal($("layer2Formations").children.length, 2);
assert.equal($("layer2Capabilities").children.length, 9);
assert.equal($("layer2ZoneDetails").children.length, 12);
assert.equal($("layer2Mechanisms").children.length, 3);

assert.ok($("layer2Status").textContent.includes("unverified"));
""")


@pytest.mark.parametrize("mode", [
    "missing", "incorrect", "empty",
    "truncated", "extended",
])
def test_failed_authentication_cannot_collect(
    application, monkeypatch, mode,
):
    app, key, manager, service = application

    before = manager.components
    calls = []

    def prohibited(self):
        calls.append(True)
        raise AssertionError("Unauthorized collection attempted")

    monkeypatch.setattr(
        MonitoringService, "get_layer2", prohibited,
    )

    values = {
        "incorrect": "invalid-key",
        "empty": "",
        "truncated": key[:-1],
        "extended": key+"x",
    }

    headers = (
        {} if mode == "missing"
        else {"X-API-Key": values[mode]}
    )

    with TestClient(app) as client:
        response = client.get(ENDPOINT, headers=headers)

    assert response.status_code == 401
    assert key not in response.text
    assert calls == []
    assert manager.components == before


@pytest.mark.parametrize("method", [
    "POST", "PUT", "PATCH", "DELETE",
])
@pytest.mark.parametrize("authenticated", [False, True])
def test_write_requests_cannot_modify_registry(
    application, method, authenticated,
):
    app, key, manager, _ = application
    before = manager.components

    headers = (
        {"X-API-Key": key} if authenticated else {}
    )

    with TestClient(app) as client:
        response = client.request(
            method, ENDPOINT, headers=headers,
        )

    assert response.status_code == 405
    assert manager.components == before


@pytest.mark.parametrize("mode", [
    "authenticated", "missing", "incorrect",
    "service_unavailable", "auth_unavailable",
])
def test_monitoring_response_cache_prevention(application, mode):
    app, key, _, _ = application

    headers = {"X-API-Key": key}
    expected = 200

    if mode == "missing":
        headers = {}
        expected = 401
    elif mode == "incorrect":
        headers = {"X-API-Key": "incorrect"}
        expected = 401
    elif mode == "service_unavailable":
        app.state.monitoring_service = None
        expected = 503
    elif mode == "auth_unavailable":
        app.state.monitoring_api_key = None
        expected = 503

    with TestClient(app) as client:
        response = client.get(ENDPOINT, headers=headers)

    assert response.status_code == expected

    directives = {
        value.strip().lower()
        for value in response.headers.get(
            "Cache-Control", ""
        ).split(",")
    }

    assert "no-store" in directives
    assert key not in response.text


def test_successful_collection_preserves_registry(application):
    _, _, manager, _ = application
    before = manager.components

    first = authenticated_payload(application)
    second = authenticated_payload(application)

    assert first["component_inventory"] == second["component_inventory"]
    assert first["formations"] == second["formations"]
    assert first["segmentation"] == second["segmentation"]

    assert manager.components == before


@pytest.mark.parametrize("field", AUTHORITY_FIELDS)
@pytest.mark.parametrize("mode", ["true", "missing"])
def test_api_payload_authority_escalation_blocked(
    application, field, mode,
):
    payload = authenticated_payload(application)

    assert payload[field] is False

    if mode == "true":
        payload[field] = True
    else:
        del payload[field]

    execute(payload, r"""
renderLayer2(fixture);

assert.equal(
    $("layer2Status").textContent,
    "Invalid Layer 2 monitoring response."
);

assert.equal($("layer2Components").textContent, "—");
assert.equal($("layer2Verified").textContent, "—");
assert.equal($("layer2Formations").children.length, 0);
assert.equal($("layer2Capabilities").children.length, 0);
""")


@pytest.mark.parametrize("capability", CAPABILITIES)
def test_api_capability_boundary(application, capability):
    payload = authenticated_payload(application)

    item = next(
        entry for entry in payload["capabilities"]
        if entry["capability"] == capability
    )

    assert item["operational_execution_authorized"] is False
    assert item["operational_evidence_authenticated"] is False

    if capability in (
        "COMPONENT_INVENTORY", "FORMATION_STATUS",
    ):
        assert item["state"] == "RUNTIME_REPORTED"

    elif capability in (
        "SECURITY_TELEMETRY", "SECURITY_EVENTS",
    ):
        assert item["state"] == "MISSING"

    else:
        assert item["state"] == "REFERENCE_REVIEWABLE"


@pytest.mark.parametrize("mechanism", ["ASLFR", "CADR", "ACRR"])
def test_nested_mechanism_authority_escalation(
    application, mechanism,
):
    payload = authenticated_payload(application)

    payload["defensive_mechanisms"][mechanism][
        "operational_execution_authorized"
    ] = True

    execute(payload, r"""
renderLayer2(fixture);

assert.equal(
    $("layer2Status").textContent,
    "Invalid Layer 2 monitoring response."
);
assert.equal($("layer2Mechanisms").children.length, 0);
""")


@pytest.mark.parametrize("field", [
    "live_topology_verified",
    "live_policy_verified",
    "live_segmentation_verified",
    "operational_allow_rules_verified",
])
def test_nested_topology_authority_escalation(application, field):
    payload = authenticated_payload(application)
    payload["segmentation"][field] = True

    execute(payload, r"""
renderLayer2(fixture);

assert.equal(
    $("layer2Status").textContent,
    "Invalid Layer 2 monitoring response."
);
assert.equal($("layer2ZoneDetails").children.length, 0);
""")


@pytest.mark.parametrize("field", [
    "operational_execution_authorized",
    "operational_evidence_authenticated",
])
def test_nested_capability_authority_escalation(application, field):
    payload = authenticated_payload(application)
    payload["capabilities"][0][field] = True

    execute(payload, r"""
renderLayer2(fixture);

assert.equal(
    $("layer2Status").textContent,
    "Invalid Layer 2 monitoring response."
);
assert.equal($("layer2Capabilities").children.length, 0);
""")


@pytest.mark.parametrize("offset", [
    -5001, 300000, 600000,
])
def test_api_snapshot_time_rejection(application, offset):
    payload = authenticated_payload(application)

    execute(payload, (
        "Date.now = () => Date.parse(fixture.collected_at) + "
        + str(offset) + ";\n"
        + r"""
renderLayer2(fixture);

assert.equal(
    $("layer2Status").textContent,
    "Stale or invalid Layer 2 snapshot."
);

assert.equal($("layer2Components").textContent, "—");
"""
    ))


@pytest.mark.parametrize("message", [
    "Authentication failed.",
    "Monitoring key cleared.",
    "Layer 2 endpoint unavailable.",
    "Invalid Layer 2 monitoring response.",
])
def test_protected_api_payload_clear(application, message):
    payload = authenticated_payload(application)

    execute(payload, (
        r"""
renderLayer2(fixture);
assert.equal($("layer2Components").textContent, "4 / 4");
"""
        + "clearLayer2(" + json.dumps(message) + ");\n"
        + r"""
assert.equal($("layer2Components").textContent, "—");
assert.equal($("layer2Zones").textContent, "—");
assert.equal($("layer2Deny").textContent, "—");
assert.equal($("layer2Verified").textContent, "—");

for (const id of [
    "layer2Formations", "layer2Capabilities",
    "layer2ZoneDetails", "layer2Mechanisms"
]) {
    assert.equal($(id).children.length, 0);
}
"""
        + 'assert.equal($("layer2Status").textContent, '
        + json.dumps(message) + ");\n"
    ))


def test_rejected_payload_removes_prior_valid_data(application):
    payload = authenticated_payload(application)

    execute(payload, r"""
renderLayer2(fixture);
assert.equal($("layer2Components").textContent, "4 / 4");

fixture.operational_execution_authorized = true;
renderLayer2(fixture);

assert.equal($("layer2Components").textContent, "—");
assert.equal($("layer2Formations").children.length, 0);

assert.equal(
    $("layer2Status").textContent,
    "Invalid Layer 2 monitoring response."
);
""")


def test_reversed_roles_api_dashboard_integration():
    application = build_application(
        components(reverse=True)
    )

    payload = authenticated_payload(application)

    execute(payload, r"""
renderLayer2(fixture);

const text = flatten($("layer2Formations"));

assert.ok(
    text.includes("L2-PRIMARY-STANDBY Current role: active")
);
assert.ok(
    text.includes("L2-PRIMARY-ACTIVE Current role: standby")
);

assert.ok(
    text.includes("L2-SECONDARY-STANDBY Current role: active")
);
assert.ok(
    text.includes("L2-SECONDARY-ACTIVE Current role: standby")
);
""")


def test_authentication_reconfiguration(application):
    app, key, manager, _ = application
    before = manager.components
    replacement = secrets.token_hex(32)

    with TestClient(app) as client:
        assert client.get(
            ENDPOINT, headers={"X-API-Key": key},
        ).status_code == 200

        app.state.monitoring_api_key = replacement

        assert client.get(
            ENDPOINT, headers={"X-API-Key": key},
        ).status_code == 401

        assert client.get(
            ENDPOINT, headers={"X-API-Key": replacement},
        ).status_code == 200

    assert manager.components == before


def test_no_sensitive_api_payload(application):
    app, key, _, _ = application
    payload = authenticated_payload(application)

    forbidden = {
        "observer_id", "evidence_sha256",
        "api_key", "shared_secret",
        "password", "database_path", "traceback",
    }

    def inspect(value):
        if isinstance(value, dict):
            assert not forbidden.intersection(value)

            for child in value.values():
                inspect(child)

        elif isinstance(value, list):
            for child in value:
                inspect(child)

    inspect(payload)
    assert key not in json.dumps(payload)


@pytest.mark.parametrize("endpoint", [
    "health", "overview", "components",
    "formations", "aslfr", "cadr",
    "events", "audit", "acrr", "layer1", "layer2",
])
def test_monitoring_authentication_consistency(application, endpoint):
    app, key, _, _ = application

    with TestClient(app) as client:
        response = client.get(
            "/api/v1/monitoring/"+endpoint
        )

    assert response.status_code == 401
    assert key not in response.text


def test_invalid_component_live_claim_blocked(application):
    payload = authenticated_payload(application)

    payload["component_inventory"]["components"][0][
        "live_security_verified"
    ] = True

    execute(payload, r"""
renderLayer2(fixture);

assert.equal(
    $("layer2Status").textContent,
    "Invalid Layer 2 monitoring response."
);
""")


def test_invalid_formation_live_claim_blocked(application):
    payload = authenticated_payload(application)

    payload["formations"][0][
        "operational_readiness_verified"
    ] = True

    execute(payload, r"""
renderLayer2(fixture);

assert.equal(
    $("layer2Status").textContent,
    "Invalid Layer 2 monitoring response."
);
""")


def test_injected_text_remains_inert_after_api_collection(application):
    payload = authenticated_payload(application)

    payload["component_inventory"]["components"][0]["status"] = (
        "<img src=x onerror=alert(1)>"
    )

    execute(payload, r"""
renderLayer2(fixture);

assert.ok(
    flatten($("layer2Formations")).includes(
        "<img src=x onerror=alert(1)>"
    )
);

function inspect(element) {
    assert.notEqual(element.tag, "img");
    element.children.forEach(inspect);
}

inspect($("layer2Formations"));
""")


def test_authenticated_response_not_operational_evidence(application):
    payload = authenticated_payload(application)

    assert payload["read_only"] is True
    assert payload["reference_decision"] == "DENY"
    assert payload["human_review_required"] is True
    assert payload["verified_live_capabilities"] == 0
    assert payload["snapshot_atomic"] is False

    assert payload["reference_comparison_scope"] == (
        "LOCAL_SELF_CONSISTENCY_ONLY"
    )

    for field in AUTHORITY_FIELDS:
        assert payload[field] is False
