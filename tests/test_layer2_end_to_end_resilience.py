"""Layer 2 failure containment and recovery regression.

All monitoring responses originate from isolated application
instances. Mutations are applied only to copied test payloads.

No live defensive operation or network mutation is authorized.
"""

import copy
import json
import secrets

import pytest

from fastapi.testclient import TestClient

from test_layer2_monitoring import components
from test_layer2_dashboard import execute
from test_layer2_end_to_end import build_application
from test_layer2_runtime_security import (
    authenticated_payload,
    AUTHORITY_FIELDS,
    ENDPOINT,
)


def payload(reverse=False):
    return authenticated_payload(
        build_application(components(reverse=reverse))
    )


def mutate(snapshot, path, value):
    target = snapshot

    for part in path[:-1]:
        target = target[part]

    target[path[-1]] = value


INVALID_FIELDS = (
    (("schema_version",), 2),
    (("layer_id",), 3),
    (("read_only",), False),
    (("reference_decision",), "ALLOW"),
    (("human_review_required",), False),
    (("snapshot_atomic",), True),
    (("verified_live_capabilities",), 1),
    (("reference_comparison_scope",), "INVALID"),

    (("component_inventory", "expected_count"), 5),
    (("component_inventory", "reported_count"), -1),
    (("component_inventory", "reported_count"), 5),
    (("component_inventory", "reported_count"), "4"),
    (("component_inventory", "operational_health_verified"), True),

    (("component_inventory", "components", 0, "layer_id"), 1),
    (("component_inventory", "components", 0, "role"), "unknown"),
    (("component_inventory", "components", 0, "formation"), "unknown"),
    (("component_inventory", "components", 0, "component_generation"), -1),
    (("component_inventory", "components", 0, "component_generation"), 1.5),
    (("component_inventory", "components", 0, "component_generation"), "0"),
    (("component_inventory", "components", 0, "component_id"), "L1-PRIMARY-ACTIVE"),
    (("component_inventory", "components", 0, "live_security_verified"), True),

    (("segmentation", "zone_count"), 13),
    (("segmentation", "zone_count"), -1),
    (("segmentation", "directed_policy_count"), 145),
    (("segmentation", "default_deny_count"), 145),
    (("segmentation", "directed_policy_count"), 143),
    (("segmentation", "live_topology_verified"), True),
    (("segmentation", "live_policy_verified"), True),
    (("segmentation", "live_segmentation_verified"), True),
    (("segmentation", "operational_allow_rules_verified"), True),

    (("segmentation", "zones", 0, "zone_id"), "L2-PRIMARY-Z99"),
    (("segmentation", "zones", 0, "formation"), "unknown"),

    (("formations", 0, "operational_readiness_verified"), True),
    (("formations", 0, "formation"), "unknown"),

    (("capabilities", 0, "capability"), "UNKNOWN_CAPABILITY"),
    (("capabilities", 0, "state"), "OPERATIONAL"),
    (("capabilities", 0, "operational_execution_authorized"), True),
    (("capabilities", 0, "operational_evidence_authenticated"), True),

    (("defensive_mechanisms", "ASLFR", "implementation"), "LIVE"),
    (("defensive_mechanisms", "CADR", "runtime_operation_state"), "ACTIVE"),
    (("defensive_mechanisms", "ACRR", "live_operation_verified"), True),
)


RECOVERY_ASSERTIONS = r"""
const accepted = JSON.parse(JSON.stringify(fixture));

renderLayer2(accepted);

assert.equal($("layer2Components").textContent, "4 / 4");
assert.equal($("layer2Verified").textContent, "0");

renderLayer2(rejected);

assert.equal(
    $("layer2Status").textContent,
    "Invalid Layer 2 monitoring response."
);

for (const id of [
    "layer2Components", "layer2Zones",
    "layer2Deny", "layer2Verified"
]) {
    assert.equal($(id).textContent, "—");
}

for (const id of [
    "layer2Formations", "layer2Capabilities",
    "layer2ZoneDetails", "layer2Mechanisms"
]) {
    assert.equal($(id).children.length, 0);
}

renderLayer2(accepted);

assert.equal($("layer2Components").textContent, "4 / 4");
assert.equal($("layer2Zones").textContent, "12");
assert.equal($("layer2Deny").textContent, "144");
assert.equal($("layer2Verified").textContent, "0");

assert.equal($("layer2Formations").children.length, 2);
assert.equal($("layer2Capabilities").children.length, 9);
assert.equal($("layer2ZoneDetails").children.length, 12);
assert.equal($("layer2Mechanisms").children.length, 3);

assert.ok(
    $("layer2Status").textContent.includes("unverified")
);
"""


def verify_recovery(valid, invalid):
    execute(
        valid,
        "const rejected = " + json.dumps(invalid) + ";\n"
        + RECOVERY_ASSERTIONS,
    )


@pytest.mark.parametrize(
    "path,value",
    INVALID_FIELDS,
    ids=[
        ".".join(map(str, path)) + "=" + str(value)
        for path, value in INVALID_FIELDS
    ],
)
def test_malformed_snapshot_containment_and_recovery(path, value):
    valid = payload()
    invalid = copy.deepcopy(valid)

    mutate(invalid, path, value)

    assert invalid != valid

    verify_recovery(valid, invalid)


@pytest.mark.parametrize("field", AUTHORITY_FIELDS)
def test_missing_authority_boundary_and_recovery(field):
    valid = payload()
    invalid = copy.deepcopy(valid)

    assert invalid[field] is False
    del invalid[field]

    verify_recovery(valid, invalid)


@pytest.mark.parametrize("category", [
    "components", "formations", "capabilities", "zones",
])
@pytest.mark.parametrize("reverse", [False, True])
def test_duplicate_identity_containment(category, reverse):
    valid = payload(reverse)
    invalid = copy.deepcopy(valid)

    if category == "components":
        collection = invalid["component_inventory"]["components"]
    elif category == "zones":
        collection = invalid["segmentation"]["zones"]
    else:
        collection = invalid[category]

    collection[1] = copy.deepcopy(collection[0])

    verify_recovery(valid, invalid)


@pytest.mark.parametrize("category", [
    "component_inventory",
    "segmentation",
    "formations",
    "capabilities",
    "defensive_mechanisms",
])
@pytest.mark.parametrize("mode", ["missing", "null"])
def test_missing_monitoring_section_and_recovery(category, mode):
    valid = payload()
    invalid = copy.deepcopy(valid)

    if mode == "missing":
        del invalid[category]
    else:
        invalid[category] = None

    verify_recovery(valid, invalid)


@pytest.mark.parametrize("category", [
    "components", "formations", "capabilities", "zones",
])
def test_inconsistent_collection_length_and_recovery(category):
    valid = payload()
    invalid = copy.deepcopy(valid)

    if category == "components":
        collection = invalid["component_inventory"]["components"]
    elif category == "zones":
        collection = invalid["segmentation"]["zones"]
    else:
        collection = invalid[category]

    collection.pop()

    verify_recovery(valid, invalid)


@pytest.mark.parametrize("reverse", [False, True])
def test_repeated_rejected_snapshots_do_not_accumulate_data(reverse):
    valid = payload(reverse)

    execute(valid, r"""
for (let iteration = 0; iteration < 5; iteration++) {
    renderLayer2(fixture);

    assert.equal($("layer2Components").textContent, "4 / 4");
    assert.equal($("layer2Formations").children.length, 2);
    assert.equal($("layer2Capabilities").children.length, 9);
    assert.equal($("layer2ZoneDetails").children.length, 12);

    const invalid = JSON.parse(JSON.stringify(fixture));
    invalid.operational_execution_authorized = true;

    renderLayer2(invalid);

    assert.equal($("layer2Components").textContent, "—");
    assert.equal($("layer2Formations").children.length, 0);
    assert.equal($("layer2Capabilities").children.length, 0);
    assert.equal($("layer2ZoneDetails").children.length, 0);
    assert.equal($("layer2Mechanisms").children.length, 0);
}

renderLayer2(fixture);

assert.equal($("layer2Components").textContent, "4 / 4");
assert.equal($("layer2Verified").textContent, "0");
assert.equal($("layer2Capabilities").children.length, 9);
""")


@pytest.mark.parametrize("identities", [
    (),
    ("L2-PRIMARY-ACTIVE",),
    ("L2-SECONDARY-STANDBY",),
    ("L2-PRIMARY-ACTIVE", "L2-SECONDARY-ACTIVE"),
    (
        "L2-PRIMARY-ACTIVE",
        "L2-PRIMARY-STANDBY",
        "L2-SECONDARY-ACTIVE",
        "L2-SECONDARY-STANDBY",
    ),
])
def test_repeated_authentication_and_service_interruption(identities):
    source = components()

    mapping = {
        name: source[name] for name in identities
    }

    app, key, manager, service = build_application(mapping)
    before = manager.components

    with TestClient(app) as client:
        for iteration in range(3):
            for headers in (
                {},
                {"X-API-Key": "invalid-key"},
            ):
                denied = client.get(ENDPOINT, headers=headers)

                assert denied.status_code == 401
                assert key not in denied.text

            app.state.monitoring_service = None

            unavailable = client.get(
                ENDPOINT,
                headers={"X-API-Key": key},
            )

            assert unavailable.status_code == 503
            assert key not in unavailable.text

            app.state.monitoring_service = service

            recovered = client.get(
                ENDPOINT,
                headers={"X-API-Key": key},
            )

            assert recovered.status_code == 200

            snapshot = recovered.json()

            assert snapshot["component_inventory"][
                "reported_count"
            ] == len(identities)

            assert snapshot["verified_live_capabilities"] == 0
            assert snapshot["reference_decision"] == "DENY"

            for field in AUTHORITY_FIELDS:
                assert snapshot[field] is False

            assert manager.components == before

    expected = json.dumps(
        str(len(identities)) + " / 4"
    )

    execute(snapshot, (
        r"""
renderLayer2(fixture);
"""
        + 'assert.equal($("layer2Components").textContent, '
        + expected + ');\n'
        + r"""
assert.equal($("layer2Verified").textContent, "0");

clearLayer2("Layer 2 endpoint unavailable.");

assert.equal($("layer2Components").textContent, "—");
assert.equal($("layer2Formations").children.length, 0);

renderLayer2(fixture);
"""
        + 'assert.equal($("layer2Components").textContent, '
        + expected + ');\n'
        + r"""
assert.equal($("layer2Verified").textContent, "0");
"""
    ))


@pytest.mark.parametrize("reverse", [False, True])
def test_multiple_credential_replacements_preserve_registry(reverse):
    app, key, manager, _ = build_application(
        components(reverse=reverse)
    )

    before = manager.components
    retired = []

    with TestClient(app) as client:
        for _ in range(3):
            retired.append(key)
            replacement = secrets.token_hex(32)

            assert replacement not in retired

            app.state.monitoring_api_key = replacement

            for old_key in retired:
                response = client.get(
                    ENDPOINT,
                    headers={"X-API-Key": old_key},
                )

                assert response.status_code == 401

                for credential in (*retired, replacement):
                    assert credential not in response.text

            response = client.get(
                ENDPOINT,
                headers={"X-API-Key": replacement},
            )

            assert response.status_code == 200

            for credential in (*retired, replacement):
                assert credential not in response.text

            snapshot = response.json()

            for field in AUTHORITY_FIELDS:
                assert snapshot[field] is False

            assert manager.components == before

            key = replacement

    execute(snapshot, r"""
renderLayer2(fixture);

assert.equal($("layer2Components").textContent, "4 / 4");
assert.equal($("layer2Verified").textContent, "0");

clearLayer2("Authentication failed.");

assert.equal($("layer2Components").textContent, "—");
assert.equal($("layer2Capabilities").children.length, 0);

renderLayer2(fixture);

assert.equal($("layer2Components").textContent, "4 / 4");
assert.equal($("layer2Verified").textContent, "0");
""")


@pytest.mark.parametrize("offset", [
    -5001, -60000, 300000, 300001, 900000,
])
def test_invalid_time_then_valid_time_recovery(offset):
    valid = payload()

    execute(valid, (
        r"""
const collected = Date.parse(fixture.collected_at);

renderLayer2(fixture);

assert.equal($("layer2Components").textContent, "4 / 4");
"""
        + "Date.now = () => collected + "
        + str(offset) + ";\n"
        + r"""
renderLayer2(fixture);

assert.equal(
    $("layer2Status").textContent,
    "Stale or invalid Layer 2 snapshot."
);

assert.equal($("layer2Components").textContent, "—");
assert.equal($("layer2Capabilities").children.length, 0);

Date.now = () => collected + 1000;

renderLayer2(fixture);

assert.equal($("layer2Components").textContent, "4 / 4");
assert.equal($("layer2Verified").textContent, "0");
"""
    ))


@pytest.mark.parametrize("offset", [-5000, 0, 299999])
def test_valid_freshness_boundaries(offset):
    valid = payload()

    execute(valid, (
        "Date.now = () => Date.parse(fixture.collected_at) + "
        + str(offset) + ";\n"
        + r"""
renderLayer2(fixture);

assert.equal($("layer2Components").textContent, "4 / 4");
assert.equal($("layer2Verified").textContent, "0");
assert.ok($("layer2Status").textContent.includes("unverified"));
"""
    ))
