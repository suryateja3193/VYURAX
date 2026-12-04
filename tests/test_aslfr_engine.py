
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
    *,
    event_store=None,
):
    manager = ComponentManager(event_store=event_store)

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
    store = EventStore(tmp_path / "recovery_test.db")
    manager, engine = create_test_engine(event_store=store)

    assert manager.event_store is store
    assert engine.recovery_store is store

    before = store.get_components()

    assert len(before) == 2
    assert all(
        record["component_generation"] == 0
        for record in before
    )

    engine.failover(
        "primary_firewall",
        health_check=lambda component: True,
    )

    records = store.get_recovery_records()

    assert len(records) == 1
    assert records[0]["active_component_id"] == "primary_firewall"
    assert records[0]["standby_component_id"] == "primary_firewall_standby"
    assert records[0]["state"] == "COMPLETED"

    active = manager.get_component("primary_firewall")
    standby = manager.get_component("primary_firewall_standby")

    assert active.role == ComponentRole.STANDBY
    assert standby.role == ComponentRole.ACTIVE

    assert active.standby_for == standby.component_id
    assert standby.standby_for is None

    assert active.component_generation == 1
    assert standby.component_generation == 1

    persisted = {
        record["component_id"]: record
        for record in store.get_components()
    }

    assert len(persisted) == 2

    assert persisted["primary_firewall"]["role"] == "standby"
    assert persisted["primary_firewall_standby"]["role"] == "active"

    assert persisted["primary_firewall"]["standby_for"] == (
        "primary_firewall_standby"
    )
    assert persisted["primary_firewall_standby"]["standby_for"] is None

    assert all(
        record["component_generation"] == 1
        for record in persisted.values()
    )

    assert active.config_verified is True
    assert standby.config_verified is True

    assert all(
        record["config_verified"] is True
        for record in persisted.values()
    )

    assert engine.recovery_journal_errors == []


def test_failed_failover_marks_recovery_aborted(tmp_path):
    store = EventStore(tmp_path / "recovery_test.db")
    manager, engine = create_test_engine(event_store=store)

    assert manager.event_store is store
    assert engine.recovery_store is store

    before = store.get_components()

    assert len(before) == 2
    assert all(
        record["component_generation"] == 0
        for record in before
    )

    with pytest.raises(
        RuntimeError,
        match="replacement health check failed",
    ):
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

    assert active.standby_for is None
    assert standby.standby_for == active.component_id

    assert active.component_generation == 0
    assert standby.component_generation == 0

    assert active.config_verified is True
    assert standby.config_verified is True

    assert store.get_components() == before

    assert engine.recovery_journal_errors == []


def test_component_transition_persistence_failure_rolls_back_successful_promotion(
    tmp_path,
    monkeypatch,
):
    store = EventStore(tmp_path / "recovery_test.db")

    manager, engine = create_test_engine(
        event_store=store,
    )

    assert manager.event_store is store
    assert engine.recovery_store is store

    before = {
        component_id: manager.get_component_snapshot(component_id)
        for component_id in (
            "primary_firewall",
            "primary_firewall_standby",
        )
    }

    original_objects = {
        component_id: manager.get_component(component_id)
        for component_id in before
    }

    # White-box reference capture verifies that an
    # unconfirmed recovery cannot replace internal entries.
    internal_objects = {
        component_id: manager._components[component_id]
        for component_id in before
    }

    assert original_objects == before

    persisted_before = store.get_components()

    assert len(persisted_before) == 2

    persistence_calls = []

    def fail_component_transition(
        recovery_id,
        components,
        new_state,
        *,
        expected_snapshots=None,
    ):
        persistence_calls.append((
            recovery_id,
            components,
            new_state,
            expected_snapshots,
        ))

        journal = store.get_recovery_record(recovery_id)

        assert journal is not None
        assert journal["state"] == "PREPARED"

        raise RuntimeError("Simulated atomic persistence failure")

    monkeypatch.setattr(
        store,
        "persist_component_transition",
        fail_component_transition,
    )

    with pytest.raises(
        RuntimeError,
        match="reconciliation is required",
    ):
        engine.failover(
            "primary_firewall",
            health_check=lambda component: True,
        )

    # Ensure the intended persistence failure was reached.

    assert len(persistence_calls) == 1

    (
        attempted_recovery_id,
        attempted_components,
        attempted_state,
        attempted_baselines,
    ) = persistence_calls[0]

    assert attempted_recovery_id
    assert attempted_state == "COMPLETED"

    assert attempted_baselines is not None
    assert len(attempted_baselines) == 2

    assert {
        component.component_id: component
        for component in attempted_baselines
    } == before

    assert all(
        component is not original_objects[component.component_id]
        for component in attempted_baselines
    )

    assert len(attempted_components) == 2

    assert {
        component.component_id
        for component in attempted_components
    } == set(before)

    assert all(
        component is not original_objects[component.component_id]
        for component in attempted_components
    )

    assert all(
        component.component_generation
        == before[component.component_id].component_generation
        for component in attempted_components
    )

    assert store.get_components() == persisted_before

    # An unconfirmed transaction must not publish
    # promotion, abort, trust or generation changes.

    assert all(
        manager.get_component_snapshot(component_id) == baseline
        for component_id, baseline in before.items()
    )

    # Public retrieval must return independent snapshots.
    for component_id, original in original_objects.items():

        current = manager.get_component(component_id)

        assert current == original == before[component_id]
        assert current is not original

        assert (
            manager._components[component_id]
            is internal_objects[component_id]
        )

    active = manager.get_component("primary_firewall")
    standby = manager.get_component("primary_firewall_standby")

    assert active.role == ComponentRole.ACTIVE
    assert active.status == ComponentStatus.UNAVAILABLE
    assert active.standby_for is None

    assert standby.role == ComponentRole.STANDBY
    assert standby.standby_for == "primary_firewall"

    assert len(engine.recovery_journal_errors) == 1
    assert (
        engine.recovery_journal_errors[0]["error"]
        == "Simulated atomic persistence failure"
    )
    assert engine.recovery_journal_errors[0]["requested_state"] == "COMPLETED"

    records = store.get_recovery_records()

    assert len(records) == 1
    assert records[0]["state"] == "REQUIRES_RECONCILIATION"
    assert records[0]["recovery_id"] == attempted_recovery_id

    assert store.get_recovery_records(
        state="PREPARED"
    ) == []

    assert store.get_recovery_records(
        state="REQUIRES_RECONCILIATION"
    ) == records

    assert manager._recovery_in_progress is False
    assert not manager._lock._is_owned()
    assert not engine._lock._is_owned()

    assert manager._uncertain_recovery_components == set(before)

    for component_id in before:

        with pytest.raises(
            PermissionError,
            match="Recovery reconciliation is required",
        ):
            manager.assert_recovery_unrestricted(
                component_id
            )

    reopened_store = EventStore(
        tmp_path / "recovery_test.db"
    )

    restored = ComponentManager(
        event_store=reopened_store
    )

    assert restored.load_persisted_components() == 2
    assert restored._uncertain_recovery_components == set()

    assert reopened_store.get_recovery_records() == records
    assert reopened_store.get_components() == persisted_before

    for component_id, baseline in before.items():

        assert (
            restored.get_component_snapshot(component_id)
            == baseline
        )

        with pytest.raises(
            PermissionError,
            match="Unresolved recovery ownership",
        ):
            restored.assert_recovery_unrestricted(
                component_id
            )

    restored_engine = ASLFREngine(restored)

    retry_callbacks = []

    def forbidden_retry_callback(component):

        retry_callbacks.append(component)

        return True

    with pytest.raises(
        PermissionError,
        match="Unresolved recovery ownership",
    ):
        restored_engine.failover(
            "primary_firewall",
            health_check=forbidden_retry_callback,
        )

    assert retry_callbacks == []
    assert reopened_store.get_recovery_records() == records
    assert reopened_store.get_components() == persisted_before
    assert restored._recovery_in_progress is False


def test_aborted_component_transition_persistence_failure_preserves_rollback(
    tmp_path,
    monkeypatch,
):
    store = EventStore(tmp_path / "recovery_test.db")

    manager, engine = create_test_engine(
        event_store=store,
    )

    assert manager.event_store is store
    assert engine.recovery_store is store

    before = {
        component_id: manager.get_component_snapshot(component_id)
        for component_id in (
            "primary_firewall",
            "primary_firewall_standby",
        )
    }

    original_objects = {
        component_id: manager.get_component(component_id)
        for component_id in before
    }

    # White-box reference capture verifies that an
    # unconfirmed recovery cannot replace internal entries.
    internal_objects = {
        component_id: manager._components[component_id]
        for component_id in before
    }

    assert original_objects == before

    persisted_before = store.get_components()

    assert len(persisted_before) == 2

    persistence_calls = []

    def fail_component_transition(
        recovery_id,
        components,
        new_state,
        *,
        expected_snapshots=None,
    ):
        persistence_calls.append((
            recovery_id,
            components,
            new_state,
            expected_snapshots,
        ))

        journal = store.get_recovery_record(recovery_id)

        assert journal is not None
        assert journal["state"] == "PREPARED"

        raise RuntimeError("Simulated atomic persistence failure")

    monkeypatch.setattr(
        store,
        "persist_component_transition",
        fail_component_transition,
    )

    with pytest.raises(
        RuntimeError,
        match="reconciliation is required",
    ):
        engine.failover(
            "primary_firewall",
            health_check=lambda component: False,
        )

    # Ensure the intended persistence failure was reached.

    assert len(persistence_calls) == 1

    (
        attempted_recovery_id,
        attempted_components,
        attempted_state,
        attempted_baselines,
    ) = persistence_calls[0]

    assert attempted_recovery_id
    assert attempted_state == "ABORTED"

    assert attempted_baselines is not None
    assert len(attempted_baselines) == 2

    assert {
        component.component_id: component
        for component in attempted_baselines
    } == before

    assert all(
        component is not original_objects[component.component_id]
        for component in attempted_baselines
    )

    assert len(attempted_components) == 2

    assert {
        component.component_id
        for component in attempted_components
    } == set(before)

    assert all(
        component is not original_objects[component.component_id]
        for component in attempted_components
    )

    assert all(
        component.component_generation
        == before[component.component_id].component_generation
        for component in attempted_components
    )

    assert store.get_components() == persisted_before

    # An unconfirmed transaction must not publish
    # promotion, abort, trust or generation changes.

    assert all(
        manager.get_component_snapshot(component_id) == baseline
        for component_id, baseline in before.items()
    )

    # Public retrieval must return independent snapshots.
    for component_id, original in original_objects.items():

        current = manager.get_component(component_id)

        assert current == original == before[component_id]
        assert current is not original

        assert (
            manager._components[component_id]
            is internal_objects[component_id]
        )

    active = manager.get_component("primary_firewall")
    standby = manager.get_component("primary_firewall_standby")

    assert active.role == ComponentRole.ACTIVE
    assert standby.role == ComponentRole.STANDBY

    assert len(engine.recovery_journal_errors) == 1
    assert (
        engine.recovery_journal_errors[0]["error"]
        == "Simulated atomic persistence failure"
    )
    assert engine.recovery_journal_errors[0]["requested_state"] == "ABORTED"

    records = store.get_recovery_records()

    assert len(records) == 1
    assert records[0]["state"] == "REQUIRES_RECONCILIATION"
    assert records[0]["recovery_id"] == attempted_recovery_id

    assert store.get_recovery_records(
        state="PREPARED"
    ) == []

    assert store.get_recovery_records(
        state="REQUIRES_RECONCILIATION"
    ) == records

    assert manager._recovery_in_progress is False
    assert not manager._lock._is_owned()
    assert not engine._lock._is_owned()

    assert manager._uncertain_recovery_components == set(before)

    for component_id in before:

        with pytest.raises(
            PermissionError,
            match="Recovery reconciliation is required",
        ):
            manager.assert_recovery_unrestricted(
                component_id
            )

    reopened_store = EventStore(
        tmp_path / "recovery_test.db"
    )

    restored = ComponentManager(
        event_store=reopened_store
    )

    assert restored.load_persisted_components() == 2
    assert restored._uncertain_recovery_components == set()

    assert reopened_store.get_recovery_records() == records
    assert reopened_store.get_components() == persisted_before

    for component_id, baseline in before.items():

        assert (
            restored.get_component_snapshot(component_id)
            == baseline
        )

        with pytest.raises(
            PermissionError,
            match="Unresolved recovery ownership",
        ):
            restored.assert_recovery_unrestricted(
                component_id
            )

    restored_engine = ASLFREngine(restored)

    retry_callbacks = []

    def forbidden_retry_callback(component):

        retry_callbacks.append(component)

        return True

    with pytest.raises(
        PermissionError,
        match="Unresolved recovery ownership",
    ):
        restored_engine.failover(
            "primary_firewall",
            health_check=forbidden_retry_callback,
        )

    assert retry_callbacks == []
    assert reopened_store.get_recovery_records() == records
    assert reopened_store.get_components() == persisted_before
    assert restored._recovery_in_progress is False


def test_compromised_component_remains_untrusted_and_restricted_when_transition_persistence_fails(
    tmp_path,
    monkeypatch,
):
    store = EventStore(tmp_path / "recovery_test.db")

    manager, engine = create_test_engine(
        active_status=ComponentStatus.COMPROMISED,
        event_store=store,
    )

    assert manager.event_store is store
    assert engine.recovery_store is store

    before = {
        component_id: manager.get_component_snapshot(component_id)
        for component_id in (
            "primary_firewall",
            "primary_firewall_standby",
        )
    }

    original_objects = {
        component_id: manager.get_component(component_id)
        for component_id in before
    }

    # White-box reference capture verifies that an
    # unconfirmed recovery cannot replace internal entries.
    internal_objects = {
        component_id: manager._components[component_id]
        for component_id in before
    }

    assert original_objects == before

    persisted_before = store.get_components()

    assert len(persisted_before) == 2

    persistence_calls = []

    def fail_component_transition(
        recovery_id,
        components,
        new_state,
        *,
        expected_snapshots=None,
    ):
        persistence_calls.append((
            recovery_id,
            components,
            new_state,
            expected_snapshots,
        ))

        journal = store.get_recovery_record(recovery_id)

        assert journal is not None
        assert journal["state"] == "PREPARED"

        raise RuntimeError("Simulated atomic persistence failure")

    monkeypatch.setattr(
        store,
        "persist_component_transition",
        fail_component_transition,
    )

    with pytest.raises(
        RuntimeError,
        match="reconciliation is required",
    ):
        engine.failover(
            "primary_firewall",
            health_check=lambda component: False,
        )

    # Ensure the intended persistence failure was reached.

    assert len(persistence_calls) == 1

    (
        attempted_recovery_id,
        attempted_components,
        attempted_state,
        attempted_baselines,
    ) = persistence_calls[0]

    assert attempted_recovery_id
    assert attempted_state == "ABORTED"

    assert attempted_baselines is not None
    assert len(attempted_baselines) == 2

    assert {
        component.component_id: component
        for component in attempted_baselines
    } == before

    assert all(
        component is not original_objects[component.component_id]
        for component in attempted_baselines
    )

    assert len(attempted_components) == 2

    assert {
        component.component_id
        for component in attempted_components
    } == set(before)

    assert all(
        component is not original_objects[component.component_id]
        for component in attempted_components
    )

    assert all(
        component.component_generation
        == before[component.component_id].component_generation
        for component in attempted_components
    )

    # The attempted abort must still request proper fencing.
    # Persistence failure must not weaken the proposed transition.

    proposed = {
        component.component_id: component
        for component in attempted_components
    }

    assert (
        proposed["primary_firewall"].status
        == ComponentStatus.FENCED
    )

    assert (
        proposed["primary_firewall"].config_verified
        is False
    )

    assert (
        proposed["primary_firewall"].role
        == ComponentRole.ACTIVE
    )

    assert (
        proposed["primary_firewall"].standby_for
        is None
    )

    assert (
        proposed["primary_firewall_standby"]
        == before["primary_firewall_standby"]
    )

    assert store.get_components() == persisted_before

    active = manager.get_component("primary_firewall")
    standby = manager.get_component("primary_firewall_standby")

    assert active.role == ComponentRole.ACTIVE
    # An unconfirmed fencing transition must not be published
    # as committed component state.

    assert active.status == ComponentStatus.COMPROMISED
    assert active.config_verified is False

    assert (
        before["primary_firewall"].config_verified
        is False
    )

    assert all(
        manager.get_component_snapshot(component_id)
        == baseline
        for component_id, baseline in before.items()
    )

    # Public retrieval must return independent snapshots.
    for component_id, original in original_objects.items():

        current = manager.get_component(component_id)

        assert current == original == before[component_id]
        assert current is not original

        assert (
            manager._components[component_id]
            is internal_objects[component_id]
        )

    assert all(
        manager.get_component_snapshot(component_id)
        .component_generation
        == baseline.component_generation
        for component_id, baseline in before.items()
    )
    assert active.standby_for is None

    assert standby.role == ComponentRole.STANDBY
    assert standby.standby_for == "primary_firewall"

    assert len(engine.recovery_journal_errors) == 1
    assert (
        engine.recovery_journal_errors[0]["error"]
        == "Simulated atomic persistence failure"
    )
    assert engine.recovery_journal_errors[0]["requested_state"] == "ABORTED"

    records = store.get_recovery_records()

    assert len(records) == 1
    assert records[0]["state"] == "REQUIRES_RECONCILIATION"
    assert records[0]["recovery_id"] == attempted_recovery_id

    assert store.get_recovery_records(
        state="PREPARED"
    ) == []

    assert store.get_recovery_records(
        state="REQUIRES_RECONCILIATION"
    ) == records

    assert manager._recovery_in_progress is False
    assert not manager._lock._is_owned()
    assert not engine._lock._is_owned()

    # Both affected components must be restricted independently
    # of their last confirmed component snapshots.

    assert manager._uncertain_recovery_components == set(before)

    for component_id in before:

        with pytest.raises(
            PermissionError,
            match="Recovery reconciliation is required",
        ):

            manager.assert_recovery_unrestricted(
                component_id
            )

    # A new registry does not inherit process-local restrictions.
    # Durable unresolved recovery ownership must still deny
    # authorization for both affected components.

    restored = ComponentManager(
        event_store=store
    )

    assert restored.load_persisted_components() == 2

    assert restored._uncertain_recovery_components == set()

    for component_id, baseline in before.items():

        assert (
            restored.get_component_snapshot(component_id)
            == baseline
        )

        with pytest.raises(
            PermissionError,
            match="Unresolved recovery ownership",
        ):

            restored.assert_recovery_unrestricted(
                component_id
            )

    # Retrying recovery must not create another journal
    # record or invoke replacement verification.

    callbacks = []

    def retry_health_check(component):

        callbacks.append(component)
        return True

    with pytest.raises(
        PermissionError,
        match="Recovery reconciliation is required",
    ):

        engine.failover(
            "primary_firewall",
            health_check=retry_health_check,
        )

    assert callbacks == []
    assert len(persistence_calls) == 1

    assert store.get_recovery_records() == records

    assert store.get_components() == persisted_before

    assert all(
        manager.get_component_snapshot(component_id)
        == baseline
        for component_id, baseline in before.items()
    )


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


def test_interrupted_failover_requires_reconciliation_and_preserves_ownership(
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

    before = {
        component_id: manager.get_component_snapshot(component_id)
        for component_id in (
            active.component_id,
            standby.component_id,
        )
    }

    persisted_before = store.get_components()

    assert len(persisted_before) == 2

    assert all(
        component.component_generation == 0
        for component in before.values()
    )

    initial_callbacks = []

    def initial_health_check(component):
        initial_callbacks.append(component)
        return True

    engine = ASLFREngine(manager)

    original_create = store.create_recovery_record

    prepared_intents = []

    def persist_then_interrupt(**kwargs):
        assert original_create(**kwargs) is True

        journal = store.get_recovery_record(
            kwargs["recovery_id"]
        )

        assert journal is not None
        assert journal["state"] == "PREPARED"

        prepared_intents.append(journal)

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
            health_check=initial_health_check,
        )

    assert active.role == ComponentRole.ACTIVE
    assert standby.role == ComponentRole.STANDBY
    assert standby.standby_for == active.component_id

    assert initial_callbacks == []

    assert manager._uncertain_recovery_components == set(before)

    for component_id, baseline in before.items():

        assert (
            manager.get_component_snapshot(component_id)
            == baseline
        )

        with pytest.raises(
            PermissionError,
            match="Recovery reconciliation is required",
        ):

            manager.assert_recovery_unrestricted(
                component_id
            )

    for original in (active, standby):

        current = manager.get_component(original.component_id)

        assert current == before[original.component_id]
        assert current == original
        assert current is not original

    assert store.get_components() == persisted_before

    # Reopen the database to simulate process restart.
    reopened_store = EventStore(database_path)

    reconciliation_records = reopened_store.get_recovery_records(
        state="REQUIRES_RECONCILIATION"
    )

    assert len(reconciliation_records) == 1

    recovery = reconciliation_records[0]

    assert recovery["active_component_id"] == active.component_id
    assert recovery["standby_component_id"] == standby.component_id
    assert recovery["state"] == "REQUIRES_RECONCILIATION"

    assert len(prepared_intents) == 1

    original_intent = prepared_intents[0]

    assert original_intent["state"] == "PREPARED"

    assert set(recovery) == set(original_intent)

    for field, value in original_intent.items():

        if field not in ("state", "updated_at"):

            assert recovery[field] == value

    assert reopened_store.get_recovery_records(
        state="PREPARED"
    ) == []

    assert reopened_store.get_recovery_records() == (
        reconciliation_records
    )

    assert engine.recovery_journal_errors == []

    assert manager._recovery_in_progress is False
    assert not manager._lock._is_owned()
    assert not engine._lock._is_owned()

    # Both participants are registered and otherwise
    # constitute a valid recovery pair.

    assert active.component_id in before
    assert standby.component_id in before

    assert active.role == ComponentRole.ACTIVE
    assert active.status == ComponentStatus.UNAVAILABLE

    assert standby.role == ComponentRole.STANDBY
    assert standby.status == ComponentStatus.HEALTHY
    assert standby.config_verified is True
    assert standby.standby_for == active.component_id

    with pytest.raises(ValueError):
        reopened_store.create_recovery_record(
            recovery_id="competing-recovery",
            active_component_id=active.component_id,
            standby_component_id=standby.component_id,
            formation="primary",
            layer_id=1,
            previous_status="unavailable",
            reason="Attempt to reuse unresolved recovery ownership",
        )

    assert reopened_store.get_recovery_record(
        "competing-recovery"
    ) is None

    assert reopened_store.get_recovery_records() == (
        reconciliation_records
    )

    # Restore persisted components into a new manager.
    restarted_manager = ComponentManager(event_store=reopened_store)

    restored_count = restarted_manager.load_persisted_components()
    assert restored_count == 2

    # Create a new engine, as would happen after process restart.
    restarted_engine = ASLFREngine(restarted_manager)

    # A fresh registry has no inherited local restrictions.
    # Durable unresolved ownership must independently deny
    # authorization for both components.

    assert restarted_manager._uncertain_recovery_components == set()

    for component_id, baseline in before.items():

        assert (
            restarted_manager.get_component_snapshot(
                component_id
            )
            == baseline
        )

        with pytest.raises(
            PermissionError,
            match="Unresolved recovery ownership",
        ):

            restarted_manager.assert_recovery_unrestricted(
                component_id
            )

    journal_before_retry = reopened_store.get_recovery_records()

    assert journal_before_retry == reconciliation_records

    retry_callbacks = []
    retry_intent_calls = []

    def retry_health_check(component):
        retry_callbacks.append(component)
        return True

    def unexpected_recovery_intent(*args, **kwargs):
        retry_intent_calls.append((args, kwargs))
        pytest.fail(
            "Restricted recovery must not attempt "
            "durable intent creation."
        )

    monkeypatch.setattr(
        reopened_store,
        "create_recovery_record",
        unexpected_recovery_intent,
    )

    # Reject the operation at the authorization boundary,
    # before attempting another durable recovery intent.

    with pytest.raises(
        PermissionError,
        match="Unresolved recovery ownership",
    ):

        restarted_engine.failover(
            "primary_firewall",
            health_check=retry_health_check,
        )

    assert retry_callbacks == []
    assert retry_intent_calls == []

    restored_active = restarted_manager.get_component("primary_firewall")
    restored_standby = restarted_manager.get_component(
        "primary_firewall_standby"
    )

    assert restored_active.role == ComponentRole.ACTIVE
    assert restored_active.status == ComponentStatus.UNAVAILABLE
    assert restored_standby.role == ComponentRole.STANDBY
    assert restored_standby.standby_for == restored_active.component_id

    remaining_reconciliation = reopened_store.get_recovery_records(
        state="REQUIRES_RECONCILIATION"
    )

    assert len(remaining_reconciliation) == 1
    assert remaining_reconciliation[0]["recovery_id"] == recovery["recovery_id"]

    # No additional journal record or state transition
    # may occur following the rejected recovery request.

    assert (
        reopened_store.get_recovery_records()
        == journal_before_retry
    )

    assert remaining_reconciliation == reconciliation_records

    assert (
        reopened_store.get_components()
        == persisted_before
    )

    for component_id, baseline in before.items():

        restored_snapshot = (
            restarted_manager.get_component_snapshot(
                component_id
            )
        )

        assert restored_snapshot == baseline

        assert (
            restored_snapshot.component_generation
            == baseline.component_generation
        )

    assert restarted_manager._recovery_in_progress is False

    assert not restarted_manager._lock._is_owned()
    assert not restarted_engine._lock._is_owned()

    assert reopened_store.get_recovery_records(
        state="PREPARED"
    ) == []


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
