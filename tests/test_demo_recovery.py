"""Controlled automatic logical recovery demonstration tests."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from backend.app.demo_runtime import (
    create_demonstration_runtime,
)
from backend.app.core.demo_service import (
    DemonstrationService,
)
from backend.app.core.component_manager import (
    ComponentManager,
    ComponentRole,
    ComponentStatus,
    Formation,
)
from backend.app.core.event_store import EventStore


@pytest.fixture
def demo(tmp_path, monkeypatch):
    home = tmp_path / "private-home"
    home.mkdir(mode=0o700)

    monkeypatch.setenv("HOME", str(home))

    monkeypatch.delenv(
        "VYURAX_EVENT_STORE_PATH",
        raising=False,
    )

    return create_demonstration_runtime()


def pair(demo, formation):
    manager = demo.runtime.component_manager

    components = [
        item
        for item in manager.components.values()
        if (
            item.layer_id == 1
            and item.formation == Formation(formation)
        )
    ]

    assert len(components) == 2

    active = next(
        item for item in components
        if item.role == ComponentRole.ACTIVE
    )

    standby = next(
        item for item in components
        if item.role == ComponentRole.STANDBY
    )

    return active, standby


@pytest.mark.parametrize(
    "formation",
    ["primary", "secondary"],
)
def test_automatic_failover(demo, formation):
    manager = demo.runtime.component_manager

    active, standby = pair(demo, formation)

    before = {
        key: manager.get_component_snapshot(key)
        for key in manager.components
    }

    result = DemonstrationService(
        demo
    ).run_recovery(formation)

    assert result.outcome == "FAILOVER_COMPLETED"
    assert result.classification == "SYNTHETIC_LABORATORY"
    assert result.operational_authorization is False
    assert result.trust_restored is False
    assert result.affected_component_id == active.component_id
    assert result.replacement_component_id == standby.component_id
    assert result.recovery_id is not None
    assert result.duration_ns > 0

    affected = manager.get_component_snapshot(
        active.component_id
    )

    replacement = manager.get_component_snapshot(
        standby.component_id
    )

    assert affected.status == ComponentStatus.FENCED
    assert affected.role == ComponentRole.STANDBY
    assert affected.config_verified is False

    assert replacement.status == ComponentStatus.HEALTHY
    assert replacement.role == ComponentRole.ACTIVE

    assert affected.standby_for == replacement.component_id

    for key, snapshot in before.items():
        if key not in {
            active.component_id,
            standby.component_id,
        }:
            assert manager.get_component_snapshot(key) == snapshot

    records = demo.runtime.event_store.get_recovery_records()

    assert len(records) == 1
    assert records[0]["state"] == "COMPLETED"
    assert records[0]["recovery_id"] == result.recovery_id


@pytest.mark.parametrize(
    "formation",
    ["primary", "secondary"],
)
def test_recovery_persistence(demo, formation):
    result = DemonstrationService(
        demo
    ).run_recovery(formation)

    assert result.outcome == "FAILOVER_COMPLETED"

    store = EventStore(demo.database_path)

    manager = ComponentManager(event_store=store)

    assert manager.load_persisted_components() == 32

    affected = manager.get_component_snapshot(
        result.affected_component_id
    )

    replacement = manager.get_component_snapshot(
        result.replacement_component_id
    )

    assert affected.status == ComponentStatus.FENCED
    assert affected.config_verified is False
    assert affected.role == ComponentRole.STANDBY

    assert replacement.status == ComponentStatus.HEALTHY
    assert replacement.role == ComponentRole.ACTIVE

    assert store.get_recovery_record(
        result.recovery_id
    )["state"] == "COMPLETED"


@pytest.mark.parametrize(
    "formation",
    ["primary", "secondary"],
)
def test_unavailable_standby_blocks_recovery(
    demo,
    formation,
):
    manager = demo.runtime.component_manager

    active, standby = pair(demo, formation)

    manager.update_component_status(
        standby.component_id,
        ComponentStatus.UNAVAILABLE,
        expected_generation=standby.component_generation,
    )

    result = DemonstrationService(
        demo
    ).run_recovery(formation)

    assert result.outcome == "BLOCKED_NO_ELIGIBLE_STANDBY"
    assert result.trust_restored is False
    assert result.operational_authorization is False

    affected = manager.get_component_snapshot(
        active.component_id
    )

    replacement = manager.get_component_snapshot(
        standby.component_id
    )

    assert affected.status in {
        ComponentStatus.COMPROMISED,
        ComponentStatus.FENCED,
    }

    assert affected.config_verified is False

    assert replacement.role == ComponentRole.STANDBY

    assert not any(
        record["state"] == "COMPLETED"
        for record in
        demo.runtime.event_store.get_recovery_records()
    )


def test_duplicate_recovery_rejected(demo):
    service = DemonstrationService(demo)

    result = service.run_recovery("primary")

    assert result.outcome == "FAILOVER_COMPLETED"

    with pytest.raises(RuntimeError):
        service.run_recovery("secondary")

    assert len(
        demo.runtime.event_store.get_recovery_records()
    ) == 1


@pytest.mark.parametrize(
    "formation",
    ["invalid", None],
)
def test_invalid_scenario_rejected(demo, formation):
    service = DemonstrationService(demo)

    with pytest.raises(ValueError):
        service.run_recovery(formation)

    assert all(
        component.status == ComponentStatus.HEALTHY
        for component in
        demo.runtime.component_manager.components.values()
    )

    assert demo.runtime.event_store.get_recovery_records() == []


def test_concurrent_recovery_rejected(demo):
    service = DemonstrationService(demo)
    barrier = Barrier(2)

    def attempt(formation):
        barrier.wait(timeout=10)

        try:
            return service.run_recovery(
                formation
            ).outcome

        except RuntimeError:
            return "REJECTED"

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(
            executor.map(
                attempt,
                ["primary", "secondary"],
            )
        )

    assert sorted(results) == [
        "FAILOVER_COMPLETED",
        "REJECTED",
    ]

    assert len(
        demo.runtime.event_store.get_recovery_records()
    ) == 1
