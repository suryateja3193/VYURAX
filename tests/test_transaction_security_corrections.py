"""Transaction security corrections using isolated databases."""

import sqlite3
from contextlib import closing, nullcontext
from dataclasses import replace
from unittest.mock import patch

import pytest

from backend.app.core.component_manager import (
    ComponentManager, SecurityComponent,
    ComponentRole, ComponentStatus, Formation,
)
from backend.app.core.event_store import EventStore
from backend.app.core.aslfr_engine import ASLFREngine


@pytest.fixture(params=tuple(Formation), ids=lambda f: f.value)
def formation(request):
    return request.param


def setup(tmp_path, formation, durable=True,
          status=ComponentStatus.UNAVAILABLE):
    database = tmp_path / "transaction.sqlite3"
    store = EventStore(database) if durable else None
    manager = ComponentManager(event_store=store)

    common = dict(
        formation=formation, layer_id=1,
        function="external_perimeter_defense",
    )

    manager.register_many([
        SecurityComponent(
            component_id="active", role=ComponentRole.ACTIVE,
            status=status,
            config_verified=status is ComponentStatus.UNAVAILABLE,
            **common,
        ),
        SecurityComponent(
            component_id="standby", role=ComponentRole.STANDBY,
            status=ComponentStatus.HEALTHY,
            standby_for="active", config_verified=True,
            **common,
        ),
        SecurityComponent(
            component_id="unrelated", role=ComponentRole.ACTIVE,
            status=ComponentStatus.HEALTHY,
            config_verified=True, **common,
        ),
    ])
    return manager, store, database


def restore(database):
    manager = ComponentManager(event_store=EventStore(database))
    assert manager.load_persisted_components() == 3
    return manager


def intent(manager, store, recovery_id="diagnostic"):
    active = manager.get_component_snapshot("active")
    standby = manager.get_component_snapshot("standby")
    return store.create_recovery_record(
        recovery_id=recovery_id,
        active_component_id="active",
        standby_component_id="standby",
        formation=active.formation.value,
        layer_id=1, previous_status=active.status.value,
        reason="Permanent transaction security regression",
        expected_snapshots=(active, standby),
    )


# K-04: 24 durable ownership scenarios.

@pytest.mark.parametrize("state", ["PREPARED", "REQUIRES_RECONCILIATION"])
@pytest.mark.parametrize("subject", ["active", "standby"])
@pytest.mark.parametrize("interface", ["manager", "single", "batch"])
def test_unresolved_ownership_blocks_ordinary_mutation(
    tmp_path, formation, state, subject, interface
):
    manager, store, database = setup(tmp_path, formation)
    assert intent(manager, store) is True

    if state != "PREPARED":
        assert store.update_recovery_state("diagnostic", state) is True

    manager = restore(database)
    store = manager.event_store
    before = dict(manager.components)
    rows = store.get_components()
    journal = store.get_recovery_records()

    candidate = replace(before[subject], status=ComponentStatus.DEGRADED)

    with pytest.raises(PermissionError):
        if interface == "manager":
            manager.update_component_status(
                subject, ComponentStatus.DEGRADED, expected_generation=0
            )
        elif interface == "single":
            store.store_component(
                candidate, require_existing=True,
                expected_snapshot=before[subject],
            )
        else:
            unrelated = replace(
                before["unrelated"], status=ComponentStatus.DEGRADED
            )
            store.store_components(
                [unrelated, candidate], allow_update=True
            )

    assert dict(manager.components) == before
    assert store.get_components() == rows
    assert store.get_recovery_records() == journal

    assert manager.update_component_status(
        subject, before[subject].status, expected_generation=0
    ) == before[subject]

    emergency = manager.invalidate_component_trust(
        subject, expected_generation=0
    )
    assert emergency.component_generation == 1
    assert emergency.config_verified is False

    assert manager.update_component_status(
        "unrelated", ComponentStatus.DEGRADED, expected_generation=0
    ).component_generation == 1

    assert store.get_recovery_records() == journal
    assert dict(restore(database).components) == dict(manager.components)


# K-04: 8 local uncertainty scenarios.

@pytest.mark.parametrize("durable", [False, True])
@pytest.mark.parametrize("subject", ["active", "standby"])
def test_local_uncertainty_blocks_ordinary_mutation(
    tmp_path, formation, durable, subject
):
    manager, store, database = setup(tmp_path, formation, durable)
    before = dict(manager.components)
    manager.mark_recovery_uncertain(subject)

    with pytest.raises(PermissionError):
        manager.update_component_status(
            subject, ComponentStatus.DEGRADED, expected_generation=0
        )

    assert dict(manager.components) == before

    result = manager.update_component_status(
        subject, ComponentStatus.COMPROMISED, expected_generation=0
    )

    assert result.config_verified is False
    assert result.component_generation == 1

    with pytest.raises(PermissionError):
        manager.assert_recovery_unrestricted(subject)


# K-05: 16 commitment and stale-reader scenarios.

@pytest.mark.parametrize("subject", ["active", "standby"])
@pytest.mark.parametrize("mode", ["normal", "before", "lost", "false"])
def test_component_commitment_uncertainty(
    tmp_path, formation, subject, mode
):
    manager, store, database = setup(tmp_path, formation)
    peer = restore(database)
    before = dict(manager.components)
    real = store.store_component
    calls = []

    def persist(*args, **kwargs):
        calls.append(True)
        if mode == "before":
            raise OSError("Precommit failure")
        result = real(*args, **kwargs)
        if mode == "lost":
            raise OSError("Lost commit acknowledgement")
        return False if mode == "false" else result

    with patch.object(store, "store_component", side_effect=persist):
        if mode == "normal":
            manager.invalidate_component_trust(subject, expected_generation=0)
        else:
            with pytest.raises((OSError, RuntimeError)):
                manager.invalidate_component_trust(subject, expected_generation=0)

    assert len(calls) == 1
    fresh = restore(database)

    assert fresh.get_component_snapshot(subject).component_generation == (
        0 if mode == "before" else 1
    )

    if mode in ("lost", "false"):
        assert dict(manager.components) == before
        with pytest.raises(PermissionError):
            manager.assert_recovery_unrestricted(subject)

    if mode == "before":
        assert dict(manager.components) == dict(fresh.components) == before
        manager.assert_recovery_unrestricted(subject)

    if mode == "normal":
        assert dict(manager.components) == dict(fresh.components)

    if mode != "before":
        assert fresh.get_component_snapshot(subject).config_verified is False

        with pytest.raises(PermissionError):
            peer.assert_recovery_unrestricted(subject)

        with pytest.raises((PermissionError, RuntimeError)):
            peer.get_authorized_standby("active")

    assert store.get_recovery_records() == []


# K-09: 8 stale recovery intent scenarios.

@pytest.mark.parametrize("subject", ["active", "standby"])
@pytest.mark.parametrize("mode", ["stale", "preintent"])
def test_stale_recovery_rejected_before_health_callback(
    tmp_path, formation, subject, mode
):
    manager, store, database = setup(tmp_path, formation)
    peer = restore(database)
    before = dict(manager.components)
    real = store.create_recovery_record
    calls = []

    def mutate():
        result = peer.invalidate_component_trust(
            subject, expected_generation=0
        )
        assert result.component_generation == 1

    def create(*args, **kwargs):
        if mode == "preintent":
            mutate()
        return real(*args, **kwargs)

    if mode == "stale":
        mutate()

    with patch.object(store, "create_recovery_record", side_effect=create):
        with pytest.raises((PermissionError, RuntimeError, ValueError)):
            ASLFREngine(manager).failover(
                "active", health_check=lambda c: calls.append(c) or True
            )

    assert calls == []
    assert store.get_recovery_records() == []
    assert dict(manager.components) == before
    assert restore(database).get_component_snapshot(
        subject
    ).component_generation == 1


# K-10: 6 authoritative readback scenarios.

@pytest.mark.parametrize("mode", ["insert", "journal", "component"])
def test_persistence_readback_rejects_incorrect_results(
    tmp_path, formation, mode
):
    manager, store, database = setup(tmp_path, formation)

    if mode == "journal":
        assert intent(manager, store) is True

    statements = {
        "insert": """
            CREATE TRIGGER diagnostic_fault
            BEFORE INSERT ON recovery_journal
            BEGIN SELECT RAISE(IGNORE); END
        """,
        "journal": """
            CREATE TRIGGER diagnostic_fault
            BEFORE UPDATE ON recovery_journal
            BEGIN SELECT RAISE(IGNORE); END
        """,
        "component": """
            CREATE TRIGGER diagnostic_fault
            AFTER UPDATE OF status ON security_components
            WHEN NEW.status = 'degraded'
            BEGIN
                UPDATE security_components
                SET status = 'unavailable'
                WHERE component_id = NEW.component_id;
            END
        """,
    }

    with closing(sqlite3.connect(database)) as connection:
        with connection:
            connection.execute(statements[mode])

    before = dict(manager.components)
    rows = store.get_components()
    journal = store.get_recovery_records()

    with pytest.raises(RuntimeError):
        if mode == "insert":
            intent(manager, store)
        elif mode == "journal":
            store.update_recovery_state(
                "diagnostic", "REQUIRES_RECONCILIATION"
            )
        else:
            manager.update_component_status(
                "standby", ComponentStatus.DEGRADED, expected_generation=0
            )

    assert dict(manager.components) == before
    assert store.get_components() == rows
    assert store.get_recovery_records() == journal


# K-13: 10 interruption scenarios.

@pytest.mark.parametrize("mode", [
    "intent-before", "intent-after", "callback",
    "commit-before", "commit-after",
])
def test_interruption_establishes_local_restrictions(
    tmp_path, formation, mode
):
    manager, store, database = setup(tmp_path, formation)
    before = dict(manager.components)

    def fault(real):
        def wrapped(*args, **kwargs):
            if mode.endswith("after"):
                real(*args, **kwargs)
            raise KeyboardInterrupt("Controlled interruption")
        return wrapped

    def callback(candidate):
        if mode == "callback":
            raise KeyboardInterrupt("Callback interruption")
        return True

    context = nullcontext()

    if mode.startswith("intent"):
        context = patch.object(
            store, "create_recovery_record",
            side_effect=fault(store.create_recovery_record),
        )
    elif mode.startswith("commit"):
        context = patch.object(
            store, "persist_component_transition",
            side_effect=fault(store.persist_component_transition),
        )

    with context, pytest.raises(KeyboardInterrupt):
        ASLFREngine(manager).failover("active", health_check=callback)

    assert dict(manager.components) == before
    assert manager._recovery_in_progress is False

    for subject in ("active", "standby"):
        assert subject in manager._uncertain_recovery_components
        with pytest.raises(PermissionError):
            manager.assert_recovery_unrestricted(subject)

    records = store.get_recovery_records()

    if mode == "intent-before":
        assert records == []
    elif mode == "commit-after":
        assert records[0]["state"] == "COMPLETED"
        assert restore(database).get_component(
            "standby"
        ).role is ComponentRole.ACTIVE
    else:
        assert records[0]["state"] == "REQUIRES_RECONCILIATION"


# K-14: 16 callback restriction scenarios.

@pytest.mark.parametrize("durable", [False, True])
@pytest.mark.parametrize("subject", ["active", "standby"])
@pytest.mark.parametrize("verified", [False, True])
def test_callback_restriction_prevents_recovery_commitment(
    tmp_path, formation, durable, subject, verified
):
    manager, store, database = setup(tmp_path, formation, durable)
    before = dict(manager.components)
    calls = []

    def callback(candidate):
        calls.append(candidate)
        manager.mark_recovery_uncertain(subject)
        return verified

    with pytest.raises(RuntimeError):
        ASLFREngine(manager).failover("active", health_check=callback)

    assert len(calls) == 1
    assert dict(manager.components) == before
    assert manager._recovery_in_progress is False

    for component_id in ("active", "standby"):
        with pytest.raises(PermissionError):
            manager.assert_recovery_unrestricted(component_id)

    if durable:
        assert store.get_recovery_records()[0]["state"] == "REQUIRES_RECONCILIATION"
        assert dict(restore(database).components) == before


# K-08: 12 journal and atomic outcome scenarios.

@pytest.mark.parametrize("status", [
    ComponentStatus.UNAVAILABLE,
    ComponentStatus.COMPROMISED,
    ComponentStatus.FENCED,
])
@pytest.mark.parametrize("state", ["COMPLETED", "ABORTED"])
def test_terminal_recovery_requires_atomic_validation(
    tmp_path, formation, status, state
):
    manager, store, database = setup(tmp_path, formation, status=status)
    assert intent(manager, store) is True

    before = store.get_components()
    journal = store.get_recovery_records()

    with pytest.raises(ValueError):
        store.update_recovery_state("diagnostic", state)

    assert store.get_components() == before
    assert store.get_recovery_records() == journal

    active = manager.get_component_snapshot("active")
    standby = manager.get_component_snapshot("standby")
    old, new = replace(active), replace(standby)

    if status is ComponentStatus.COMPROMISED:
        old.status = ComponentStatus.FENCED

    if state == "COMPLETED":
        old.role = ComponentRole.STANDBY
        old.standby_for = "standby"
        new.role = ComponentRole.ACTIVE
        new.standby_for = None

    expected_old = replace(
        old, component_generation=int(old != active)
    )
    expected_new = replace(
        new, component_generation=int(new != standby)
    )

    assert store.persist_component_transition(
        "diagnostic", (old, new), state,
        expected_snapshots=(active, standby),
    ) is True

    fresh = restore(database)
    assert fresh.get_component_snapshot("active") == expected_old
    assert fresh.get_component_snapshot("standby") == expected_new

    stable = store.get_recovery_records()
    rows = store.get_components()
    assert store.update_recovery_state("diagnostic", state) is True
    assert store.get_recovery_records() == stable
    assert store.get_components() == rows
