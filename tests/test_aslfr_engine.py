
import pytest
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from backend.app.core.event_store import EventStore
from backend.app.core.component_manager import (
    ComponentManager,
    ComponentRole,
    ComponentStatus,
    Formation,
    SecurityComponent,
)
from backend.app.core.aslfr_engine import ASLFREngine
from backend.app.core.event_manager import EventManager


def create_test_engine(
    active_status=ComponentStatus.UNAVAILABLE,
    standby_verified=True,
):
    manager = ComponentManager()

    active = SecurityComponent(
        component_id="primary_firewall",
        layer_id=1,
        formation=Formation.PRIMARY,
        function="firewall",
        role=ComponentRole.ACTIVE,
        status=active_status,
        config_verified=True,
    )

    standby = SecurityComponent(
        component_id="primary_firewall_standby",
        layer_id=1,
        formation=Formation.PRIMARY,
        function="firewall",
        role=ComponentRole.STANDBY,
        status=ComponentStatus.HEALTHY,
        standby_for="primary_firewall",
        config_verified=standby_verified,
    )

    manager.register(active)
    manager.register(standby)

    return manager, ASLFREngine(manager)


def test_successful_failover():
    manager, engine = create_test_engine()

    replacement = engine.failover(
        "primary_firewall",
        health_check=lambda component: True,
    )

    assert replacement.role == ComponentRole.ACTIVE

    old_component = manager.get_component("primary_firewall")

    assert old_component.role == ComponentRole.STANDBY
    assert old_component.standby_for == replacement.component_id

    assert engine.recovery_log[-1]["outcome"] == "SUCCESS"


def test_compromised_component_is_fenced():
    manager, engine = create_test_engine(
        active_status=ComponentStatus.COMPROMISED
    )

    engine.failover(
        "primary_firewall",
        health_check=lambda component: True,
    )

    old_component = manager.get_component("primary_firewall")

    assert old_component.status == ComponentStatus.FENCED


def test_unverified_standby_is_rejected():
    _, engine = create_test_engine(
        standby_verified=False
    )

    with pytest.raises(RuntimeError):
        engine.failover(
            "primary_firewall",
            health_check=lambda component: True,
        )


def test_failed_health_check_rolls_back_promotion():
    manager, engine = create_test_engine()

    with pytest.raises(RuntimeError):
        engine.failover(
            "primary_firewall",
            health_check=lambda component: False,
        )

    standby = manager.get_component("primary_firewall_standby")

    assert standby.role == ComponentRole.STANDBY
    assert standby.standby_for == "primary_firewall"

    assert engine.recovery_log[-1]["outcome"] == "FAILED"


def test_failed_failover_keeps_compromised_component_fenced():
    manager, engine = create_test_engine(
        active_status=ComponentStatus.COMPROMISED
    )

    with pytest.raises(RuntimeError):
        engine.failover(
            "primary_firewall",
            health_check=lambda component: False,
        )

    active = manager.get_component("primary_firewall")
    standby = manager.get_component("primary_firewall_standby")

    assert active.role == ComponentRole.ACTIVE
    assert active.status == ComponentStatus.FENCED
    assert active.standby_for is None

    assert standby.role == ComponentRole.STANDBY
    assert standby.standby_for == "primary_firewall"

    assert engine.recovery_log[-1]["outcome"] == "FAILED"


def test_fenced_component_allows_retry_after_failed_failover():
    manager, engine = create_test_engine(
        active_status=ComponentStatus.COMPROMISED
    )

    with pytest.raises(RuntimeError):
        engine.failover(
            "primary_firewall",
            health_check=lambda component: False,
        )

    active = manager.get_component("primary_firewall")
    standby = manager.get_component("primary_firewall_standby")

    assert active.role == ComponentRole.ACTIVE
    assert active.status == ComponentStatus.FENCED
    assert standby.role == ComponentRole.STANDBY

    replacement = engine.failover(
        "primary_firewall",
        health_check=lambda component: True,
    )

    active = manager.get_component("primary_firewall")

    assert replacement.component_id == "primary_firewall_standby"
    assert replacement.role == ComponentRole.ACTIVE

    assert active.role == ComponentRole.STANDBY
    assert active.status == ComponentStatus.FENCED
    assert active.standby_for == replacement.component_id

    assert engine.recovery_log[-1]["outcome"] == "SUCCESS"


def test_degraded_component_does_not_trigger_failover():
    _, engine = create_test_engine(
        active_status=ComponentStatus.DEGRADED
    )

    with pytest.raises(ValueError):
        engine.failover(
            "primary_firewall",
            health_check=lambda component: True,
        )


def test_successful_failover_generates_authenticated_event():
    manager = ComponentManager()

    active = SecurityComponent(
        component_id="primary_firewall",
        layer_id=1,
        formation=Formation.PRIMARY,
        function="firewall",
        role=ComponentRole.ACTIVE,
        status=ComponentStatus.UNAVAILABLE,
        config_verified=True,
    )

    standby = SecurityComponent(
        component_id="primary_firewall_standby",
        layer_id=1,
        formation=Formation.PRIMARY,
        function="firewall",
        role=ComponentRole.STANDBY,
        status=ComponentStatus.HEALTHY,
        standby_for="primary_firewall",
        config_verified=True,
    )

    manager.register(active)
    manager.register(standby)

    event_manager = EventManager(
        local_formation="primary",
        shared_secret=b"x" * 32,
    )

    engine = ASLFREngine(manager, event_manager)

    engine.failover(
        "primary_firewall",
        health_check=lambda component: True,
    )

    assert len(engine.outgoing_events) == 1

    event = engine.outgoing_events[0]

    assert event.event_type == "FAILOVER_SUCCESS"
    assert event.source_formation == "primary"
    assert event.target_formation == "secondary"
    assert event.layer_id == 1
    assert event.component_id == "primary_firewall"
    assert event.payload["recovery_outcome"] == "SUCCESS"
    assert event.signature

    assert engine.event_reporting_errors == []


def test_failed_health_check_generates_failure_event():
    manager, _ = create_test_engine()

    event_manager = EventManager(
        local_formation="primary",
        shared_secret=b"x" * 32,
    )

    engine = ASLFREngine(manager, event_manager)

    with pytest.raises(RuntimeError):
        engine.failover(
            "primary_firewall",
            health_check=lambda component: False,
        )

    assert len(engine.outgoing_events) == 1

    event = engine.outgoing_events[0]

    assert event.event_type == "FAILOVER_FAILED"
    assert event.target_formation == "secondary"
    assert event.payload["recovery_outcome"] == "FAILED"

    standby = manager.get_component("primary_firewall_standby")

    assert standby.role == ComponentRole.STANDBY
    assert standby.standby_for == "primary_firewall"


def test_event_generation_failure_does_not_undo_successful_failover():
    manager, _ = create_test_engine()

    event_manager = EventManager(
        local_formation="primary",
        shared_secret=b"x" * 32,
    )

    def failing_event_creation(**kwargs):
        raise RuntimeError("Simulated event-generation failure.")

    event_manager.create_event = failing_event_creation

    engine = ASLFREngine(manager, event_manager)

    replacement = engine.failover(
        "primary_firewall",
        health_check=lambda component: True,
    )

    assert replacement.role == ComponentRole.ACTIVE
    assert engine.recovery_log[-1]["outcome"] == "SUCCESS"
    assert engine.outgoing_events == []
    assert len(engine.event_reporting_errors) == 1

    assert (
        engine.event_reporting_errors[0]["recovery_outcome"]
        == "SUCCESS"
    )


def test_successful_failover_persists_event_immediately(tmp_path):
    manager, _ = create_test_engine()

    event_manager = EventManager(
        local_formation="primary",
        shared_secret=b"x" * 32,
    )

    store = EventStore(tmp_path / "aslfr_outbox.db")

    engine = ASLFREngine(manager, event_manager)
    engine.outbox_store = store

    engine.failover(
        "primary_firewall",
        health_check=lambda component: True,
    )

    assert len(engine.outgoing_events) == 1

    event = engine.outgoing_events[0]
    pending_events = store.get_pending_events()

    assert len(pending_events) == 1
    assert pending_events[0].event_id == event.event_id
    assert pending_events[0].event_type == "FAILOVER_SUCCESS"
    assert engine.event_reporting_errors == []


def test_outbox_persistence_failure_does_not_undo_failover():
    manager, _ = create_test_engine()

    event_manager = EventManager(
        local_formation="primary",
        shared_secret=b"x" * 32,
    )

    class FailingOutbox:
        def store_outgoing_event(self, event):
            raise RuntimeError("Simulated database failure.")

    engine = ASLFREngine(manager, event_manager)
    engine.outbox_store = FailingOutbox()

    replacement = engine.failover(
        "primary_firewall",
        health_check=lambda component: True,
    )

    assert replacement.role == ComponentRole.ACTIVE
    assert engine.recovery_log[-1]["outcome"] == "SUCCESS"
    assert len(engine.outgoing_events) == 1
    assert len(engine.event_reporting_errors) == 1

    assert (
        "Outbox persistence failed"
        in engine.event_reporting_errors[0]["error"]
    )


def test_successful_failover_marks_recovery_completed(tmp_path):
    manager, engine = create_test_engine()
    store = EventStore(tmp_path / "recovery_test.db")
    engine.recovery_store = store

    engine.failover(
        "primary_firewall",
        health_check=lambda component: True,
    )

    records = store.get_recovery_records()

    assert len(records) == 1
    assert records[0]["active_component_id"] == "primary_firewall"
    assert records[0]["standby_component_id"] == "primary_firewall_standby"
    assert records[0]["state"] == "COMPLETED"


def test_failed_failover_marks_recovery_aborted(tmp_path):
    manager, engine = create_test_engine()
    store = EventStore(tmp_path / "recovery_test.db")
    engine.recovery_store = store

    with pytest.raises(RuntimeError):
        engine.failover(
            "primary_firewall",
            health_check=lambda component: False,
        )

    records = store.get_recovery_records()

    assert len(records) == 1
    assert records[0]["state"] == "ABORTED"

    active = manager.get_component("primary_firewall")
    standby = manager.get_component("primary_firewall_standby")

    assert active.role == ComponentRole.ACTIVE
    assert standby.role == ComponentRole.STANDBY


def test_component_transition_persistence_failure_rolls_back_successful_promotion(
    tmp_path,
    monkeypatch,
):
    manager, engine = create_test_engine()
    store = EventStore(tmp_path / "recovery_test.db")
    engine.recovery_store = store

    def fail_component_transition(recovery_id, components, new_state):
        raise RuntimeError("Simulated atomic persistence failure")

    monkeypatch.setattr(
        store,
        "persist_component_transition",
        fail_component_transition,
    )

    with pytest.raises(
        RuntimeError,
        match="durable component transition failed",
    ):
        engine.failover(
            "primary_firewall",
            health_check=lambda component: True,
        )

    active = manager.get_component("primary_firewall")
    standby = manager.get_component("primary_firewall_standby")

    assert active.role == ComponentRole.ACTIVE
    assert active.status == ComponentStatus.UNAVAILABLE
    assert active.standby_for is None

    assert standby.role == ComponentRole.STANDBY
    assert standby.standby_for == "primary_firewall"

    assert len(engine.recovery_journal_errors) == 1
    assert engine.recovery_journal_errors[0]["requested_state"] == "COMPLETED"

    records = store.get_recovery_records()

    assert len(records) == 1
    assert records[0]["state"] == "PREPARED"


def test_aborted_component_transition_persistence_failure_preserves_rollback(
    tmp_path,
    monkeypatch,
):
    manager, engine = create_test_engine()
    store = EventStore(tmp_path / "recovery_test.db")
    engine.recovery_store = store

    def fail_component_transition(recovery_id, components, new_state):
        raise RuntimeError("Simulated atomic persistence failure")

    monkeypatch.setattr(
        store,
        "persist_component_transition",
        fail_component_transition,
    )

    with pytest.raises(
        RuntimeError,
        match="Failover aborted: replacement health check failed",
    ):
        engine.failover(
            "primary_firewall",
            health_check=lambda component: False,
        )

    active = manager.get_component("primary_firewall")
    standby = manager.get_component("primary_firewall_standby")

    assert active.role == ComponentRole.ACTIVE
    assert standby.role == ComponentRole.STANDBY

    assert len(engine.recovery_journal_errors) == 1
    assert engine.recovery_journal_errors[0]["requested_state"] == "ABORTED"

    records = store.get_recovery_records()

    assert len(records) == 1
    assert records[0]["state"] == "PREPARED"


def test_compromised_component_remains_fenced_when_transition_persistence_fails(
    tmp_path,
    monkeypatch,
):
    manager, engine = create_test_engine(
        active_status=ComponentStatus.COMPROMISED
    )
    store = EventStore(tmp_path / "recovery_test.db")
    engine.recovery_store = store

    def fail_component_transition(recovery_id, components, new_state):
        raise RuntimeError("Simulated atomic persistence failure")

    monkeypatch.setattr(
        store,
        "persist_component_transition",
        fail_component_transition,
    )

    with pytest.raises(
        RuntimeError,
        match="Failover aborted: replacement health check failed",
    ):
        engine.failover(
            "primary_firewall",
            health_check=lambda component: False,
        )

    active = manager.get_component("primary_firewall")
    standby = manager.get_component("primary_firewall_standby")

    assert active.role == ComponentRole.ACTIVE
    assert active.status == ComponentStatus.FENCED
    assert active.standby_for is None

    assert standby.role == ComponentRole.STANDBY
    assert standby.standby_for == "primary_firewall"

    assert len(engine.recovery_journal_errors) == 1
    assert engine.recovery_journal_errors[0]["requested_state"] == "ABORTED"

    records = store.get_recovery_records()

    assert len(records) == 1
    assert records[0]["state"] == "PREPARED"


def test_engine_automatically_uses_component_manager_event_store(tmp_path):
    store = EventStore(tmp_path / "component_state.db")
    manager = ComponentManager(event_store=store)

    active = SecurityComponent(
        component_id="primary_firewall",
        layer_id=1,
        formation=Formation.PRIMARY,
        function="firewall",
        role=ComponentRole.ACTIVE,
        status=ComponentStatus.UNAVAILABLE,
        config_verified=True,
    )

    standby = SecurityComponent(
        component_id="primary_firewall_standby",
        layer_id=1,
        formation=Formation.PRIMARY,
        function="firewall",
        role=ComponentRole.STANDBY,
        status=ComponentStatus.HEALTHY,
        standby_for="primary_firewall",
        config_verified=True,
    )

    manager.register(active)
    manager.register(standby)

    engine = ASLFREngine(manager)

    assert engine.recovery_store is store

    engine.failover(
        "primary_firewall",
        health_check=lambda component: True,
    )

    records = store.get_recovery_records()

    assert len(records) == 1
    assert records[0]["state"] == "COMPLETED"

    persisted = {
        component["component_id"]: component
        for component in store.get_components()
    }

    assert persisted["primary_firewall"]["role"] == "standby"
    assert persisted["primary_firewall_standby"]["role"] == "active"


def test_explicit_recovery_store_takes_priority_over_manager_store(
    tmp_path,
):
    manager_store = EventStore(tmp_path / "manager_store.db")
    explicit_store = EventStore(tmp_path / "explicit_store.db")

    manager = ComponentManager(event_store=manager_store)

    engine = ASLFREngine(
        manager,
        recovery_store=explicit_store,
    )

    assert engine.recovery_store is explicit_store


def test_interrupted_failover_preserves_prepared_recovery_and_ownership(
    tmp_path,
    monkeypatch,
):
    database_path = tmp_path / "interrupted_aslfr.db"
    store = EventStore(database_path)
    manager = ComponentManager(event_store=store)

    active = SecurityComponent(
        component_id="primary_firewall",
        layer_id=1,
        formation=Formation.PRIMARY,
        function="firewall",
        role=ComponentRole.ACTIVE,
        status=ComponentStatus.UNAVAILABLE,
        config_verified=True,
    )

    standby = SecurityComponent(
        component_id="primary_firewall_standby",
        layer_id=1,
        formation=Formation.PRIMARY,
        function="firewall",
        role=ComponentRole.STANDBY,
        status=ComponentStatus.HEALTHY,
        standby_for="primary_firewall",
        config_verified=True,
    )

    manager.register(active)
    manager.register(standby)

    engine = ASLFREngine(manager)

    original_create = store.create_recovery_record

    def persist_then_interrupt(**kwargs):
        assert original_create(**kwargs) is True
        raise RuntimeError("Simulated interruption after durable intent")

    monkeypatch.setattr(
        store,
        "create_recovery_record",
        persist_then_interrupt,
    )

    with pytest.raises(
        RuntimeError,
        match="Simulated interruption after durable intent",
    ):
        engine.failover(
            "primary_firewall",
            health_check=lambda component: True,
        )

    assert active.role == ComponentRole.ACTIVE
    assert standby.role == ComponentRole.STANDBY
    assert standby.standby_for == active.component_id

    # Reopen the database to simulate process restart.
    reopened_store = EventStore(database_path)

    prepared_records = reopened_store.get_recovery_records(
        state="PREPARED"
    )

    assert len(prepared_records) == 1

    recovery = prepared_records[0]

    assert recovery["active_component_id"] == active.component_id
    assert recovery["standby_component_id"] == standby.component_id
    assert recovery["state"] == "PREPARED"

    # Existing unresolved ownership blocks another recovery.
    with pytest.raises(ValueError):
        reopened_store.create_recovery_record(
            recovery_id="competing-recovery",
            active_component_id=standby.component_id,
            standby_component_id="another-primary-firewall",
            formation="primary",
            layer_id=1,
            previous_status="healthy",
            reason="Attempt to reuse unresolved recovery ownership",
        )

    # Restore persisted components into a new manager.
    restarted_manager = ComponentManager(event_store=reopened_store)

    restored_count = restarted_manager.load_persisted_components()
    assert restored_count == 2

    # Create a new engine, as would happen after process restart.
    restarted_engine = ASLFREngine(restarted_manager)

    # The unresolved PREPARED record must block another failover.
    with pytest.raises(ValueError):
        restarted_engine.failover(
            "primary_firewall",
            health_check=lambda component: True,
        )

    restored_active = restarted_manager.get_component("primary_firewall")
    restored_standby = restarted_manager.get_component(
        "primary_firewall_standby"
    )

    assert restored_active.role == ComponentRole.ACTIVE
    assert restored_active.status == ComponentStatus.UNAVAILABLE
    assert restored_standby.role == ComponentRole.STANDBY
    assert restored_standby.standby_for == restored_active.component_id

    remaining_prepared = reopened_store.get_recovery_records(
        state="PREPARED"
    )

    assert len(remaining_prepared) == 1
    assert remaining_prepared[0]["recovery_id"] == recovery["recovery_id"]


def test_concurrent_failover_requests_are_serialized():
    manager, engine = create_test_engine()
    barrier = Barrier(2)

    def request_failover():
        barrier.wait()

        try:
            result = engine.failover(
                "primary_firewall",
                health_check=lambda component: True,
            )
            return ("SUCCESS", result.component_id)

        except ValueError as exc:
            return ("REJECTED", str(exc))

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [
            executor.submit(request_failover)
            for _ in range(2)
        ]

        results = [future.result() for future in futures]

    assert sum(result[0] == "SUCCESS" for result in results) == 1
    assert sum(result[0] == "REJECTED" for result in results) == 1

    active = manager.get_component("primary_firewall")
    standby = manager.get_component("primary_firewall_standby")

    assert active.role == ComponentRole.STANDBY
    assert standby.role == ComponentRole.ACTIVE
    assert standby.standby_for is None

    assert len(engine.recovery_log) == 1
    assert engine.recovery_log[0]["outcome"] == "SUCCESS"
