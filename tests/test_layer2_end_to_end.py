"""Layer 2 end-to-end integration regression.

Exercises real in-process application instances, component
inventory conditions, authenticated HTTP responses and the
accepted JavaScript dashboard renderer.

No operational network execution is performed.
"""

import itertools
import json
import secrets

import pytest

from fastapi.testclient import TestClient

from test_layer2_monitoring import components
from test_layer2_dashboard import execute
from test_layer2_runtime_security import (
    build_application as accepted_build_application,
    authenticated_payload,
    AUTHORITY_FIELDS,
    ENDPOINT,
)



def build_application(mapping=None):
    """Preserve normal registration and support an empty test registry."""

    if mapping is None or mapping:
        return accepted_build_application(mapping)

    from types import SimpleNamespace

    from backend.app.main import create_app
    from backend.app.core.component_manager import ComponentManager
    from backend.app.core.monitoring_service import MonitoringService

    # An empty inventory means no registrations have occurred.
    # Never invoke register_many with an empty collection.
    manager = ComponentManager()

    assert len(manager.components) == 0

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

    assert "get" in app.openapi()["paths"][ENDPOINT]

    return app, key, manager, service


COMPONENT_IDS = (
    "L2-PRIMARY-ACTIVE",
    "L2-PRIMARY-STANDBY",
    "L2-SECONDARY-ACTIVE",
    "L2-SECONDARY-STANDBY",
)


def inventory_cases():
    for count in range(5):
        yield from itertools.combinations(
            COMPONENT_IDS, count
        )


INVENTORIES = tuple(inventory_cases())


@pytest.mark.parametrize("identities", INVENTORIES)
@pytest.mark.parametrize("reverse", [False, True])
def test_inventory_end_to_end(identities, reverse):
    original = components(reverse=reverse)

    selected = {
        name: original[name]
        for name in identities
    }

    application = build_application(selected)

    _, _, manager, _ = application

    before = manager.components
    payload = authenticated_payload(application)

    inventory = payload["component_inventory"]

    assert inventory["expected_count"] == 4
    assert inventory["reported_count"] == len(identities)

    assert {
        item["component_id"]
        for item in inventory["components"]
    } == set(identities)

    assert len(payload["formations"]) == 2
    assert len(payload["capabilities"]) == 9

    assert payload["segmentation"]["zone_count"] == 12
    assert payload["segmentation"]["default_deny_count"] == 144

    assert payload["verified_live_capabilities"] == 0
    assert payload["reference_decision"] == "DENY"

    for field in AUTHORITY_FIELDS:
        assert payload[field] is False

    assert manager.components == before

    expected = json.dumps(
        str(len(identities)) + " / 4"
    )

    execute(payload, (
        r"""
renderLayer2(fixture);
"""
        + 'assert.equal($("layer2Components").textContent, '
        + expected + ');\n'
        + r"""
assert.equal($("layer2Zones").textContent, "12");
assert.equal($("layer2Deny").textContent, "144");
assert.equal($("layer2Verified").textContent, "0");
assert.equal($("layer2Formations").children.length, 2);
assert.equal($("layer2Capabilities").children.length, 9);
assert.equal($("layer2ZoneDetails").children.length, 12);
assert.equal($("layer2Mechanisms").children.length, 3);
assert.ok($("layer2Status").textContent.includes("unverified"));
"""
    ))


@pytest.mark.parametrize("identities", INVENTORIES)
def test_partial_inventory_authentication_boundary(identities):
    original = components()

    selected = {
        name: original[name]
        for name in identities
    }

    app, key, manager, service = build_application(selected)
    before = manager.components

    with TestClient(app) as client:
        for headers in (
            {},
            {"X-API-Key": "invalid"},
        ):
            response = client.get(
                ENDPOINT, headers=headers,
            )

            assert response.status_code == 401
            assert key not in response.text

        response = client.get(
            ENDPOINT,
            headers={"X-API-Key": key},
        )

        assert response.status_code == 200
        assert response.json()["component_inventory"][
            "reported_count"
        ] == len(identities)

    assert manager.components == before


@pytest.mark.parametrize("identities", INVENTORIES)
def test_partial_inventory_reference_boundary(identities):
    original = components()

    application = build_application({
        name: original[name]
        for name in identities
    })

    payload = authenticated_payload(application)

    assert payload["read_only"] is True
    assert payload["snapshot_atomic"] is False
    assert payload["human_review_required"] is True

    for item in payload["capabilities"]:
        assert item["operational_execution_authorized"] is False
        assert item["operational_evidence_authenticated"] is False

    for item in payload["component_inventory"]["components"]:
        assert item["live_security_verified"] is False

    for formation in payload["formations"]:
        assert formation["operational_readiness_verified"] is False

    for name in ("ASLFR", "CADR", "ACRR"):
        item = payload["defensive_mechanisms"][name]

        assert item["implementation"] == "OFFLINE_REFERENCE"
        assert item["live_operation_verified"] is False
        assert item["operational_execution_authorized"] is False

    assert payload["segmentation"][
        "operational_allow_rules_verified"
    ] is False


@pytest.mark.parametrize("reverse", [False, True])
def test_api_service_loss_and_recovery(reverse):
    app, key, manager, service = build_application(
        components(reverse=reverse)
    )

    before = manager.components

    with TestClient(app) as client:
        headers = {"X-API-Key": key}

        initial = client.get(
            ENDPOINT, headers=headers,
        )

        assert initial.status_code == 200

        app.state.monitoring_service = None

        unavailable = client.get(
            ENDPOINT, headers=headers,
        )

        assert unavailable.status_code == 503
        assert key not in unavailable.text

        app.state.monitoring_service = service

        restored = client.get(
            ENDPOINT, headers=headers,
        )

        assert restored.status_code == 200

    assert (
        initial.json()["component_inventory"]
        == restored.json()["component_inventory"]
    )

    assert manager.components == before

    execute(restored.json(), r"""
renderLayer2(fixture);
assert.equal($("layer2Components").textContent, "4 / 4");

clearLayer2("Layer 2 endpoint unavailable.");
assert.equal($("layer2Components").textContent, "—");
assert.equal($("layer2Formations").children.length, 0);

renderLayer2(fixture);
assert.equal($("layer2Components").textContent, "4 / 4");
assert.equal($("layer2Verified").textContent, "0");
""")


@pytest.mark.parametrize("reverse", [False, True])
def test_credential_replacement_and_dashboard_recovery(reverse):
    app, key, manager, _ = build_application(
        components(reverse=reverse)
    )

    replacement = secrets.token_hex(32)
    assert replacement != key

    before = manager.components

    with TestClient(app) as client:
        initial = client.get(
            ENDPOINT,
            headers={"X-API-Key": key},
        )

        assert initial.status_code == 200

        app.state.monitoring_api_key = replacement

        rejected = client.get(
            ENDPOINT,
            headers={"X-API-Key": key},
        )

        assert rejected.status_code == 401

        restored = client.get(
            ENDPOINT,
            headers={"X-API-Key": replacement},
        )

        assert restored.status_code == 200

        for response in (initial, rejected, restored):
            assert key not in response.text
            assert replacement not in response.text

    assert manager.components == before

    execute(restored.json(), r"""
renderLayer2(fixture);
assert.equal($("layer2Components").textContent, "4 / 4");

clearLayer2("Authentication failed.");
assert.equal($("layer2Components").textContent, "—");
assert.equal($("layer2Capabilities").children.length, 0);

renderLayer2(fixture);
assert.equal($("layer2Components").textContent, "4 / 4");
assert.equal($("layer2Verified").textContent, "0");
""")


@pytest.mark.parametrize("method", [
    "POST", "PUT", "PATCH", "DELETE",
])
@pytest.mark.parametrize("reverse", [False, True])
def test_rejected_write_followed_by_valid_collection(method, reverse):
    app, key, manager, _ = build_application(
        components(reverse=reverse)
    )

    before = manager.components
    headers = {"X-API-Key": key}

    with TestClient(app) as client:
        response = client.request(
            method, ENDPOINT, headers=headers,
        )

        assert response.status_code == 405

        response = client.get(
            ENDPOINT, headers=headers,
        )

        assert response.status_code == 200

    assert manager.components == before

    execute(response.json(), r"""
renderLayer2(fixture);

assert.equal($("layer2Components").textContent, "4 / 4");
assert.equal($("layer2Verified").textContent, "0");
assert.equal($("layer2Mechanisms").children.length, 3);
""")


@pytest.mark.parametrize("reverse", [False, True])
def test_invalid_snapshot_then_valid_snapshot(reverse):
    payload = authenticated_payload(
        build_application(components(reverse=reverse))
    )

    execute(payload, r"""
renderLayer2(fixture);
assert.equal($("layer2Components").textContent, "4 / 4");

const original = fixture.operational_execution_authorized;

fixture.operational_execution_authorized = true;
renderLayer2(fixture);

assert.equal($("layer2Components").textContent, "—");
assert.equal($("layer2Formations").children.length, 0);

fixture.operational_execution_authorized = original;
renderLayer2(fixture);

assert.equal($("layer2Components").textContent, "4 / 4");
assert.equal($("layer2Verified").textContent, "0");
""")


@pytest.mark.parametrize("reverse", [False, True])
def test_stale_snapshot_then_fresh_snapshot(reverse):
    payload = authenticated_payload(
        build_application(components(reverse=reverse))
    )

    execute(payload, r"""
const collected = Date.parse(fixture.collected_at);

Date.now = () => collected + 300000;
renderLayer2(fixture);

assert.equal($("layer2Components").textContent, "—");
assert.equal($("layer2Capabilities").children.length, 0);

Date.now = () => collected + 1000;
renderLayer2(fixture);

assert.equal($("layer2Components").textContent, "4 / 4");
assert.equal($("layer2Verified").textContent, "0");
""")


@pytest.mark.parametrize("reverse", [False, True])
def test_repeated_collection_consistency(reverse):
    app, key, manager, _ = build_application(
        components(reverse=reverse)
    )

    before = manager.components
    snapshots = []

    with TestClient(app) as client:
        for _ in range(5):
            response = client.get(
                ENDPOINT,
                headers={"X-API-Key": key},
            )

            assert response.status_code == 200
            snapshots.append(response.json())

    reference = snapshots[0]

    for snapshot in snapshots[1:]:
        for field in (
            "component_inventory",
            "formations",
            "segmentation",
            "defensive_mechanisms",
        ):
            assert snapshot[field] == reference[field]

        assert snapshot["verified_live_capabilities"] == 0

    assert manager.components == before
