"""Bounded concurrent Layer 2 monitoring validation.

Requests are issued exclusively through isolated ASGI test
applications. No external targets or live network sockets
are used by these tests.
"""

import copy
import json
import secrets

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from fastapi.testclient import TestClient

from test_layer2_monitoring import components
from test_layer2_dashboard import execute
from test_layer2_end_to_end import (
    build_application,
    INVENTORIES,
)
from test_layer2_runtime_security import (
    authenticated_payload,
    AUTHORITY_FIELDS,
    ENDPOINT,
)


STABLE_FIELDS = (
    "component_inventory",
    "formations",
    "segmentation",
    "defensive_mechanisms",
)

READ_ONLY_FIELDS = (
    "operational_execution_authorized",
    "operational_evidence_authenticated",
)


def validate_snapshot(payload, expected_count):
    assert payload["layer_id"] == 2
    assert payload["read_only"] is True
    assert payload["human_review_required"] is True
    assert payload["reference_decision"] == "DENY"
    assert payload["snapshot_atomic"] is False
    assert payload["verified_live_capabilities"] == 0

    assert payload["component_inventory"][
        "expected_count"
    ] == 4

    assert payload["component_inventory"][
        "reported_count"
    ] == expected_count

    assert len(payload["component_inventory"][
        "components"
    ]) == expected_count

    assert len(payload["formations"]) == 2
    assert len(payload["capabilities"]) == 9

    assert payload["segmentation"]["zone_count"] == 12
    assert payload["segmentation"]["default_deny_count"] == 144

    for field in AUTHORITY_FIELDS:
        assert payload[field] is False

    for capability in payload["capabilities"]:
        for field in READ_ONLY_FIELDS:
            assert capability[field] is False

    for name in ("ASLFR", "CADR", "ACRR"):
        mechanism = payload["defensive_mechanisms"][name]

        assert mechanism["implementation"] == "OFFLINE_REFERENCE"
        assert mechanism["live_operation_verified"] is False
        assert mechanism["operational_execution_authorized"] is False


def concurrent_requests(app, specifications):
    """Issue synchronized, bounded requests against one app."""

    count = len(specifications)
    assert 2 <= count <= 8

    barrier = Barrier(count, timeout=20)

    def request(specification):
        method, endpoint, headers = specification

        barrier.wait()

        # Each worker owns a client. The application and
        # monitoring state are shared, not the client object.
        client = TestClient(app)

        try:
            return client.request(
                method,
                endpoint,
                headers=headers,
            )
        finally:
            client.close()

    with ThreadPoolExecutor(max_workers=count) as executor:
        futures = [
            executor.submit(request, item)
            for item in specifications
        ]

        return [
            future.result(timeout=30)
            for future in futures
        ]


def stable_snapshot_equal(first, second):
    for field in STABLE_FIELDS:
        assert first[field] == second[field]


def render_snapshot(snapshot, expected_count):
    expected = json.dumps(str(expected_count) + " / 4")

    execute(snapshot, (
        "renderLayer2(fixture);\n"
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
@pytest.mark.parametrize("reverse", [False, True])
def test_concurrent_inventory_consistency(identities, reverse):
    source = components(reverse=reverse)

    application = build_application({
        name: source[name]
        for name in identities
    })

    app, key, manager, _ = application

    before = copy.deepcopy(dict(manager.components))
    reference = authenticated_payload(application)

    specifications = [
        ("GET", ENDPOINT, {"X-API-Key": key})
        for _ in range(4)
    ]

    responses = concurrent_requests(app, specifications)

    for response in responses:
        assert response.status_code == 200
        assert key not in response.text

        assert "no-store" in response.headers.get(
            "Cache-Control", ""
        ).lower()

        snapshot = response.json()

        validate_snapshot(snapshot, len(identities))
        stable_snapshot_equal(reference, snapshot)

        assert {
            item["component_id"]
            for item in snapshot["component_inventory"]["components"]
        } == set(identities)

    assert manager.components == before

    render_snapshot(responses[-1].json(), len(identities))


@pytest.mark.parametrize("workers", [2, 4, 8])
@pytest.mark.parametrize("reverse", [False, True])
def test_concurrent_authenticated_collection(workers, reverse):
    application = build_application(
        components(reverse=reverse)
    )

    app, key, manager, _ = application
    before = copy.deepcopy(dict(manager.components))

    reference = authenticated_payload(application)

    responses = concurrent_requests(app, [
        ("GET", ENDPOINT, {"X-API-Key": key})
        for _ in range(workers)
    ])

    for response in responses:
        assert response.status_code == 200

        snapshot = response.json()

        validate_snapshot(snapshot, 4)
        stable_snapshot_equal(reference, snapshot)

        assert key not in response.text

    assert manager.components == before


@pytest.mark.parametrize("identities", INVENTORIES)
def test_concurrent_authentication_isolation(identities):
    source = components()

    app, key, manager, _ = build_application({
        name: source[name]
        for name in identities
    })

    before = copy.deepcopy(dict(manager.components))

    specifications = [
        ("GET", ENDPOINT, {}),
        ("GET", ENDPOINT, {"X-API-Key": key}),
        ("GET", ENDPOINT, {"X-API-Key": "incorrect"}),
        ("GET", ENDPOINT, {"X-API-Key": key}),
        ("GET", ENDPOINT, {"X-API-Key": ""}),
        ("GET", ENDPOINT, {"X-API-Key": key}),
    ]

    responses = concurrent_requests(app, specifications)

    assert [
        response.status_code for response in responses
    ] == [401, 200, 401, 200, 401, 200]

    valid = []

    for response in responses:
        assert key not in response.text

        assert "no-store" in response.headers.get(
            "Cache-Control", ""
        ).lower()

        if response.status_code == 200:
            snapshot = response.json()
            validate_snapshot(snapshot, len(identities))
            valid.append(snapshot)

        else:
            assert "component_inventory" not in response.json()
            assert "segmentation" not in response.json()
            assert "capabilities" not in response.json()

    for snapshot in valid[1:]:
        stable_snapshot_equal(valid[0], snapshot)

    assert manager.components == before

    render_snapshot(valid[-1], len(identities))


@pytest.mark.parametrize("method", [
    "POST", "PUT", "PATCH", "DELETE",
])
@pytest.mark.parametrize("reverse", [False, True])
def test_concurrent_write_rejection(method, reverse):
    app, key, manager, _ = build_application(
        components(reverse=reverse)
    )

    before = copy.deepcopy(dict(manager.components))
    headers = {"X-API-Key": key}

    responses = concurrent_requests(app, [
        (method, ENDPOINT, headers),
        ("GET", ENDPOINT, headers),
        (method, ENDPOINT, {}),
        ("GET", ENDPOINT, headers),
    ])

    assert [
        response.status_code for response in responses
    ] == [405, 200, 405, 200]

    first = responses[1].json()
    second = responses[3].json()

    validate_snapshot(first, 4)
    validate_snapshot(second, 4)

    stable_snapshot_equal(first, second)

    for response in responses:
        assert key not in response.text

    assert manager.components == before


@pytest.mark.parametrize("reverse", [False, True])
def test_concurrent_service_unavailability_and_recovery(reverse):
    application = build_application(
        components(reverse=reverse)
    )

    app, key, manager, service = application
    before = copy.deepcopy(dict(manager.components))

    original = authenticated_payload(application)

    headers = {"X-API-Key": key}

    app.state.monitoring_service = None

    try:
        responses = concurrent_requests(app, [
            ("GET", ENDPOINT, headers)
            for _ in range(4)
        ])

        for response in responses:
            assert response.status_code == 503
            assert key not in response.text
            assert "component_inventory" not in response.json()

    finally:
        app.state.monitoring_service = service

    recovered = concurrent_requests(app, [
        ("GET", ENDPOINT, headers)
        for _ in range(4)
    ])

    for response in recovered:
        assert response.status_code == 200
        snapshot = response.json()

        validate_snapshot(snapshot, 4)
        stable_snapshot_equal(original, snapshot)

    assert manager.components == before

    render_snapshot(recovered[-1].json(), 4)


@pytest.mark.parametrize("reverse", [False, True])
def test_concurrent_credential_replacement_boundary(reverse):
    app, key, manager, _ = build_application(
        components(reverse=reverse)
    )

    before = copy.deepcopy(dict(manager.components))

    initial = concurrent_requests(app, [
        ("GET", ENDPOINT, {"X-API-Key": key})
        for _ in range(4)
    ])

    assert all(
        response.status_code == 200
        for response in initial
    )

    replacement = secrets.token_hex(32)
    assert replacement != key

    # Credential replacement occurs between batches.
    # Do not claim atomic rotation during in-flight requests.
    app.state.monitoring_api_key = replacement

    responses = concurrent_requests(app, [
        ("GET", ENDPOINT, {"X-API-Key": key}),
        ("GET", ENDPOINT, {"X-API-Key": replacement}),
        ("GET", ENDPOINT, {"X-API-Key": key}),
        ("GET", ENDPOINT, {"X-API-Key": replacement}),
    ])

    assert [
        response.status_code for response in responses
    ] == [401, 200, 401, 200]

    for response in responses:
        assert key not in response.text
        assert replacement not in response.text

        if response.status_code == 200:
            snapshot = response.json()

            validate_snapshot(snapshot, 4)
            stable_snapshot_equal(
                initial[0].json(), snapshot
            )

    assert manager.components == before

    render_snapshot(responses[-1].json(), 4)


@pytest.mark.parametrize("reverse", [False, True])
def test_concurrent_response_object_independence(reverse):
    app, key, manager, _ = build_application(
        components(reverse=reverse)
    )

    before = copy.deepcopy(dict(manager.components))

    responses = concurrent_requests(app, [
        ("GET", ENDPOINT, {"X-API-Key": key})
        for _ in range(4)
    ])

    assert all(
        response.status_code == 200
        for response in responses
    )

    snapshots = [
        response.json() for response in responses
    ]

    reference = copy.deepcopy(snapshots[1])

    snapshots[0]["component_inventory"]["components"].clear()
    snapshots[0]["operational_execution_authorized"] = True
    snapshots[0]["capabilities"].clear()

    for snapshot in snapshots[1:]:
        validate_snapshot(snapshot, 4)
        stable_snapshot_equal(reference, snapshot)

    with TestClient(app) as client:
        response = client.get(
            ENDPOINT,
            headers={"X-API-Key": key},
        )

    assert response.status_code == 200

    validate_snapshot(response.json(), 4)
    stable_snapshot_equal(reference, response.json())

    assert manager.components == before


@pytest.mark.parametrize("reverse", [False, True])
def test_concurrent_responses_dashboard_recovery(reverse):
    app, key, manager, _ = build_application(
        components(reverse=reverse)
    )

    before = copy.deepcopy(dict(manager.components))

    responses = concurrent_requests(app, [
        ("GET", ENDPOINT, {"X-API-Key": key})
        for _ in range(4)
    ])

    assert all(
        response.status_code == 200
        for response in responses
    )

    snapshots = [
        response.json() for response in responses
    ]

    for snapshot in snapshots:
        validate_snapshot(snapshot, 4)

    execute(snapshots[0], (
        "const snapshots = " + json.dumps(snapshots) + ";\n"
        + r"""
for (const snapshot of snapshots) {
    renderLayer2(snapshot);

    assert.equal($("layer2Components").textContent, "4 / 4");
    assert.equal($("layer2Verified").textContent, "0");
    assert.equal($("layer2Formations").children.length, 2);
    assert.equal($("layer2Capabilities").children.length, 9);

    const invalid = JSON.parse(JSON.stringify(snapshot));
    invalid.operational_execution_authorized = true;

    renderLayer2(invalid);

    assert.equal($("layer2Components").textContent, "—");
    assert.equal($("layer2Formations").children.length, 0);
    assert.equal($("layer2Capabilities").children.length, 0);
    assert.equal($("layer2ZoneDetails").children.length, 0);
    assert.equal($("layer2Mechanisms").children.length, 0);
}

renderLayer2(snapshots[snapshots.length - 1]);

assert.equal($("layer2Components").textContent, "4 / 4");
assert.equal($("layer2Verified").textContent, "0");
assert.equal($("layer2Capabilities").children.length, 9);
"""
    ))

    assert manager.components == before
