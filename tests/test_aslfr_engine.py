import pytest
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
