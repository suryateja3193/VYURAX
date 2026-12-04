"""Integration security regression using temporary databases."""

import json
from itertools import product
from types import SimpleNamespace

import pytest

from backend.app.core.component_manager import (
    ComponentManager, SecurityComponent,
    ComponentRole, ComponentStatus, Formation,
)
from backend.app.core.event_store import EventStore
from backend.app.core.event_manager import EventManager
from backend.app.core.firewall_policy_engine import FirewallPolicyEngine
from backend.app.core.suricata_adapter import (
    SuricataTelemetryAdapter, SuricataAuthorizationError,
)


@pytest.fixture(params=tuple(Formation), ids=lambda f: f.value)
def formation(request):
    return request.param


def setup(tmp_path, formation, unavailable=False):
    store = EventStore(tmp_path / "integration.sqlite3")
    manager = ComponentManager(event_store=store)

    common = dict(
        formation=formation,
        layer_id=1,
        function="external_perimeter_defense",
        config_verified=True,
    )

    manager.register_many([
        SecurityComponent(
            component_id="active",
            role=ComponentRole.ACTIVE,
            status=(
                ComponentStatus.UNAVAILABLE
                if unavailable else ComponentStatus.HEALTHY
            ),
            **common,
        ),
        SecurityComponent(
            component_id="standby",
            role=ComponentRole.STANDBY,
            status=ComponentStatus.HEALTHY,
            standby_for="active",
            **common,
        ),
    ])
    return manager, store


def events(formation):
    return EventManager(
        local_formation=formation.value,
        shared_secret=b"x" * 32,
    )


# K-06: 4 permanent cases.

@pytest.mark.parametrize("state", [
    "PREPARED", "REQUIRES_RECONCILIATION"
])
def test_standby_selection_respects_durable_ownership(
    tmp_path, formation, state
):
    manager, store = setup(tmp_path, formation, unavailable=True)

    assert manager.get_authorized_standby("active").component_id == "standby"

    assert store.create_recovery_record(
        recovery_id="recovery",
        active_component_id="active",
        standby_component_id="standby",
        formation=formation.value,
        layer_id=1,
        previous_status="unavailable",
        reason="Ownership regression",
        expected_snapshots=(
            manager.get_component_snapshot("active"),
            manager.get_component_snapshot("standby"),
        ),
    ) is True

    if state != "PREPARED":
        assert store.update_recovery_state("recovery", state) is True

    peer = ComponentManager(event_store=store)
    assert peer.load_persisted_components() == 2

    before = store.get_components()
    journal = store.get_recovery_records()

    for current in (manager, peer):
        with pytest.raises(PermissionError):
            current.get_authorized_standby("active")

    assert store.get_components() == before
    assert store.get_recovery_records() == journal


# K-17: 16 permanent cases.

@pytest.mark.parametrize("stage", ["approve", "apply"])
@pytest.mark.parametrize("mode", [
    "normal", "invalidated", "unavailable", "restricted"
])
def test_firewall_renews_component_authorization(
    tmp_path, formation, stage, mode
):
    manager, store = setup(tmp_path, formation)

    engine = FirewallPolicyEngine(
        SimpleNamespace(validate=lambda *a, **k: True),
        manager, store,
    )

    assert store.create_firewall_action_record(
        action_id="diagnostic",
        action="BLOCK_HOST",
        target_ip="192.0.2.10",
        formation=formation.value,
        component_id="active",
        policy_id="diagnostic-policy",
        details="Isolated dry-run regression",
    ) is True

    if stage == "apply":
        engine.approve_action("diagnostic", "operator")

    if mode == "invalidated":
        manager.invalidate_component_trust(
            "active", expected_generation=0
        )
    elif mode == "unavailable":
        manager.update_component_status(
            "active", ComponentStatus.UNAVAILABLE,
            expected_generation=0,
        )
    elif mode == "restricted":
        manager.mark_recovery_uncertain("active")

    before = store.get_firewall_action_history("diagnostic")

    def operation():
        if stage == "approve":
            return engine.approve_action("diagnostic", "operator")
        return engine.apply_action("diagnostic")

    if mode == "normal":
        result = operation()
        assert result["state"] == (
            "APPROVED" if stage == "approve" else "APPLIED"
        )
        assert result["dry_run"] is True
    else:
        with pytest.raises(PermissionError):
            operation()
        assert store.get_firewall_action_history("diagnostic") == before


# K-19: 8 permanent cases.

@pytest.mark.parametrize("mode", [
    "normal", "malformed", "restricted", "invalidated"
])
def test_telemetry_authorization_preserves_evidence(
    tmp_path, formation, mode
):
    manager, store = setup(tmp_path, formation)

    adapter = SuricataTelemetryAdapter(
        events(formation), store, manager,
        "diagnostic-sensor", "active",
    )

    record = {
        "event_type": "alert",
        "timestamp": "2026-12-04T00:00:00+00:00",
        "src_ip": "192.0.2.10",
        "dest_ip": "198.51.100.10",
        "alert": {
            "signature_id": 1,
            "signature": "Diagnostic alert",
            "severity": 2,
        },
    }

    if mode == "malformed":
        record["alert"].pop("signature")

    path = tmp_path / "eve.json"
    path.write_text(json.dumps(record) + "\n")

    device, inode = adapter.reader.get_file_identity(path)

    def checkpoint():
        return store.get_suricata_checkpoint(
            "diagnostic-sensor", device, inode
        )

    def processed():
        return store.get_suricata_processed_records(
            "diagnostic-sensor", device, inode
        )

    before = checkpoint()
    records = processed()

    if mode == "restricted":
        manager.mark_recovery_uncertain("active")
    elif mode == "invalidated":
        manager.invalidate_component_trust(
            "active", expected_generation=0
        )

    if mode in ("restricted", "invalidated"):
        with pytest.raises(SuricataAuthorizationError):
            adapter.ingest_file(path)

        assert checkpoint() == before
        assert processed() == records
        assert adapter.reader.offset == before
        assert store.get_pending_events() == []
    else:
        result = adapter.ingest_file(path)
        assert result["records_processed"] == 1
        assert result["events_created"] == int(mode == "normal")
        assert result["rejected"] == int(mode == "malformed")
        assert checkpoint() == path.stat().st_size


# K-21: 4 permanent cases.

@pytest.mark.parametrize("adapter_type", ["firewall", "suricata"])
def test_incomplete_manager_dependency_rejected(
    tmp_path, formation, adapter_type
):
    manager, store = setup(tmp_path, formation)

    incomplete = SimpleNamespace(
        get_component=manager.get_component
    )

    with pytest.raises(ValueError, match="component manager"):
        if adapter_type == "firewall":
            FirewallPolicyEngine(
                SimpleNamespace(validate=lambda *a, **k: True),
                incomplete, store,
            )
        else:
            SuricataTelemetryAdapter(
                events(formation), store, incomplete,
                "sensor", "active",
            )

    other_store = EventStore(tmp_path / "other.sqlite3")

    with pytest.raises(ValueError, match="store mismatch"):
        if adapter_type == "firewall":
            FirewallPolicyEngine(
                SimpleNamespace(validate=lambda *a, **k: True),
                manager, other_store,
            )
        else:
            SuricataTelemetryAdapter(
                events(formation), other_store, manager,
                "sensor", "active",
            )


@pytest.mark.parametrize("verified", [False, True])
def test_recovery_ownership_isolation(tmp_path, formation, verified):
    from backend.app.core.aslfr_engine import ASLFREngine

    manager, store = setup(tmp_path, formation, unavailable=True)
    engine = ASLFREngine(manager)
    calls = []

    def callback(component):
        records = store.get_recovery_records()
        assert len(records) == 1
        assert records[0]["state"] == "PREPARED"

        with pytest.raises(PermissionError):
            manager.get_authorized_standby("active")

        calls.append(True)
        return verified

    if verified:
        result = engine.failover("active", health_check=callback)
        assert result.role is ComponentRole.ACTIVE
        assert result.component_id == "standby"
    else:
        with pytest.raises(RuntimeError, match="replacement health check failed"):
            engine.failover("active", health_check=callback)

    assert calls == [True]
    assert store.get_recovery_records()[0]["state"] == (
        "COMPLETED" if verified else "ABORTED"
    )
