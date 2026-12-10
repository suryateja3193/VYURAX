"""Layer 2 monitoring reader and service regression."""

import json

from dataclasses import replace
from types import SimpleNamespace

import pytest

from backend.app.core.component_manager import (
    ComponentManager,
    SecurityComponent,
    Formation,
    ComponentRole,
    ComponentStatus,
    MAX_COMPONENT_GENERATION,
)

from backend.app.core.layer2_monitoring import (
    Layer2MonitoringReader,
)

from backend.app.core.monitoring_service import (
    MonitoringService,
)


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
)


def components(reverse=False):
    result = {}

    for formation in Formation:
        prefix = f"L2-{formation.value.upper()}-"

        active_id = prefix+(
            "STANDBY" if reverse else "ACTIVE"
        )

        standby_id = prefix+(
            "ACTIVE" if reverse else "STANDBY"
        )

        result[active_id] = SecurityComponent(
            component_id=active_id,
            layer_id=2,
            formation=formation,
            function="network_segmentation",
            role=ComponentRole.ACTIVE,
            status=ComponentStatus.HEALTHY,
            config_verified=True,
            component_generation=10,
        )

        result[standby_id] = SecurityComponent(
            component_id=standby_id,
            layer_id=2,
            formation=formation,
            function="network_segmentation",
            role=ComponentRole.STANDBY,
            status=ComponentStatus.HEALTHY,
            standby_for=active_id,
            config_verified=True,
            component_generation=9,
        )

    return result


def snapshot(mapping):
    return Layer2MonitoringReader(
        SimpleNamespace(components=mapping)
    ).snapshot()


def denied(payload):
    assert payload["read_only"] is True
    assert payload["reference_decision"] == "DENY"
    assert payload["human_review_required"] is True
    assert payload["snapshot_atomic"] is False
    assert payload["verified_live_capabilities"] == 0

    for name in AUTHORITY_FIELDS:
        assert payload[name] is False


def capability(payload, name):
    return next(
        item for item in payload["capabilities"]
        if item["capability"] == name
    )


@pytest.mark.parametrize("reverse", (False, True))
def test_complete_runtime_inventory(reverse):
    payload = snapshot(components(reverse))
    inventory = payload["component_inventory"]

    assert inventory["state"] == "RUNTIME_REPORTED"
    assert inventory["inventory_complete"] is True
    assert inventory["reported_count"] == 4
    assert inventory["missing_component_ids"] == []
    assert payload["runtime_reported_count"] == 2
    assert payload["reference_reviewable_count"] == 5
    assert len(payload["capabilities"]) == 9

    for formation in payload["formations"]:
        assert formation["pair_reference_consistent"]
        assert formation["active_component_id"].endswith(
            "STANDBY" if reverse else "ACTIVE"
        )

    denied(payload)


@pytest.mark.parametrize("identity", tuple(components()))
def test_missing_component(identity):
    mapping = components()
    del mapping[identity]

    payload = snapshot(mapping)
    inventory = payload["component_inventory"]

    assert inventory["state"] == "INCOMPLETE"
    assert inventory["reported_count"] == 3
    assert inventory["missing_component_ids"] == [identity]
    assert inventory["inventory_complete"] is False

    denied(payload)


@pytest.mark.parametrize("identity", tuple(components()))
@pytest.mark.parametrize("field,value", (
    ("layer_id", 1),
    ("layer_id", True),
    ("function", "external_perimeter"),
    ("formation", "primary"),
    ("role", "active"),
    ("status", "healthy"),
    ("config_verified", 1),
    ("component_generation", -1),
    ("component_generation", True),
    ("component_generation", MAX_COMPONENT_GENERATION+1),
))
def test_invalid_component(identity, field, value):
    mapping = components()

    mapping[identity] = replace(
        mapping[identity],
        **{field: value},
    )

    payload = snapshot(mapping)
    inventory = payload["component_inventory"]

    assert inventory["state"] == "CONFLICTING"
    assert inventory["invalid_component_count"] == 1
    assert not inventory["inventory_complete"]

    denied(payload)


@pytest.mark.parametrize("formation", tuple(Formation))
def test_wrong_formation_identity(formation):
    mapping = components()
    key = f"L2-{formation.value.upper()}-ACTIVE"

    mapping[key] = replace(
        mapping[key],
        formation=(
            Formation.SECONDARY
            if formation is Formation.PRIMARY
            else Formation.PRIMARY
        ),
    )

    assert (
        snapshot(mapping)["component_inventory"]["state"]
        == "CONFLICTING"
    )


@pytest.mark.parametrize("formation", tuple(Formation))
def test_duplicate_current_roles(formation):
    mapping = components()
    prefix = f"L2-{formation.value.upper()}-"

    mapping[prefix+"STANDBY"] = replace(
        mapping[prefix+"STANDBY"],
        role=ComponentRole.ACTIVE,
        standby_for=None,
    )

    payload = snapshot(mapping)

    item = next(
        entry for entry in payload["formations"]
        if entry["formation"] == formation.value
    )

    assert item["state"] == "CONFLICTING"
    assert not item["pair_reference_consistent"]

    denied(payload)


@pytest.mark.parametrize("formation", tuple(Formation))
def test_invalid_standby_assignment(formation):
    mapping = components()
    key = f"L2-{formation.value.upper()}-STANDBY"

    mapping[key] = replace(
        mapping[key],
        standby_for=key,
    )

    payload = snapshot(mapping)

    assert (
        payload["component_inventory"]["state"]
        == "CONFLICTING"
    )

    denied(payload)


@pytest.mark.parametrize("status", tuple(ComponentStatus))
def test_reported_status_not_operational_health(status):
    mapping = components()
    key = "L2-PRIMARY-ACTIVE"

    mapping[key] = replace(
        mapping[key],
        status=status,
        config_verified=False,
    )

    payload = snapshot(mapping)

    item = next(
        entry for entry in
        payload["component_inventory"]["components"]
        if entry["component_id"] == key
    )

    assert item["status"] == status.value
    assert not item["config_verified_reported"]
    assert not item["live_security_verified"]

    denied(payload)


def test_empty_registry():
    payload = snapshot({})

    assert payload["component_inventory"]["reported_count"] == 0
    assert len(
        payload["component_inventory"]["missing_component_ids"]
    ) == 4

    denied(payload)


@pytest.mark.parametrize("mapping", (
    None, [], "invalid", 0,
))
def test_unavailable_registry(mapping):
    payload = snapshot(mapping)

    assert (
        payload["component_inventory"]["state"]
        == "UNAVAILABLE"
    )

    assert capability(
        payload, "COMPONENT_INVENTORY"
    )["state"] == "UNAVAILABLE"

    denied(payload)


def test_registry_bound():
    payload = snapshot({
        f"unused-{number}": None
        for number in range(129)
    })

    assert (
        payload["component_inventory"]["state"]
        == "UNAVAILABLE"
    )


def test_source_failure_redacted():
    class BrokenManager:
        @property
        def components(self):
            raise RuntimeError("private-sensitive-detail")

    payload = Layer2MonitoringReader(
        BrokenManager()
    ).snapshot()

    assert "private-sensitive-detail" not in json.dumps(payload)
    assert (
        payload["component_inventory"]["state"]
        == "UNAVAILABLE"
    )

    denied(payload)


def test_wrong_component_key():
    mapping = components()
    item = mapping.pop("L2-PRIMARY-ACTIVE")
    mapping["unexpected-key"] = item

    payload = snapshot(mapping)

    assert (
        payload["component_inventory"]["state"]
        == "CONFLICTING"
    )


def test_other_layers_ignored():
    mapping = components()

    mapping["L1-PRIMARY-ACTIVE"] = SecurityComponent(
        component_id="L1-PRIMARY-ACTIVE",
        layer_id=1,
        formation=Formation.PRIMARY,
        function="external_perimeter",
        role=ComponentRole.ACTIVE,
        status=ComponentStatus.HEALTHY,
    )

    payload = snapshot(mapping)

    assert payload["component_inventory"]["reported_count"] == 4
    assert payload["component_inventory"]["inventory_complete"]


def test_reference_topology():
    payload = snapshot(components())
    topology = payload["segmentation"]

    assert topology["state"] == "OFFLINE_REFERENCE"
    assert topology["zone_count"] == 12
    assert topology["directed_policy_count"] == 144
    assert topology["default_deny_count"] == 144
    assert topology["reference_consistent"]
    assert not topology["live_topology_verified"]
    assert not topology["live_policy_verified"]
    assert not topology["live_segmentation_verified"]

    denied(payload)


@pytest.mark.parametrize("name", ("ASLFR", "CADR", "ACRR"))
def test_mechanism_boundaries(name):
    payload = snapshot(components())

    mechanism = payload["defensive_mechanisms"][name]

    assert mechanism["implementation"] == "OFFLINE_REFERENCE"
    assert (
        mechanism["runtime_operation_state"]
        == "NOT_ESTABLISHED"
    )

    assert not mechanism["operational_execution_authorized"]
    assert not mechanism["live_operation_verified"]

    denied(payload)


@pytest.mark.parametrize("name", (
    "SECURITY_TELEMETRY",
    "SECURITY_EVENTS",
))
def test_unconnected_live_provider(name):
    payload = snapshot(components())

    assert capability(payload, name)["state"] == "MISSING"
    denied(payload)


def test_snapshot_reads_registry_once():
    class CountingManager:
        calls = 0

        @property
        def components(self):
            self.calls += 1
            return components()

    manager = CountingManager()

    Layer2MonitoringReader(manager).snapshot()

    assert manager.calls == 1


def test_actual_component_manager_read_only():
    manager = ComponentManager()
    mapping = components()

    manager.register_many(tuple(
        replace(item, component_generation=0)
        for item in mapping.values()
    ))

    before = manager.components
    payload = Layer2MonitoringReader(manager).snapshot()

    assert manager.components == before
    assert payload["component_inventory"]["reported_count"] == 4

    denied(payload)


def test_monitoring_service_integration():
    manager = ComponentManager()
    manager.register_many(tuple(
        replace(item, component_generation=0)
        for item in components().values()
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

    result = service.get_layer2()

    assert result["component_inventory"]["reported_count"] == 4
    denied(result)


def test_detached_payload():
    mapping = components()
    reader = Layer2MonitoringReader(
        SimpleNamespace(components=mapping)
    )

    first = reader.snapshot()

    first["component_inventory"]["components"][0]["status"] = (
        "modified"
    )

    first["segmentation"]["zones"].clear()

    second = reader.snapshot()

    assert len(second["segmentation"]["zones"]) == 12

    assert all(
        item["status"] == "healthy"
        for item in
        second["component_inventory"]["components"]
    )


def test_json_payload_and_reference_scope():
    payload = snapshot(components())

    assert json.loads(json.dumps(payload)) == payload

    assert (
        payload["reference_comparison_scope"]
        == "LOCAL_SELF_CONSISTENCY_ONLY"
    )

    assert not payload["independent_evidence_validation"]

    for item in payload["capabilities"]:
        assert "observer_id" not in item
        assert "evidence_sha256" not in item

    denied(payload)


@pytest.mark.parametrize("field", AUTHORITY_FIELDS)
@pytest.mark.parametrize("available", (False, True))
def test_authority_always_denied(field, available):
    payload = snapshot(
        components() if available else None
    )

    assert payload[field] is False
