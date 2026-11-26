import pytest

from threading import Event, Lock, Thread

from backend.app.core.aslfr_engine import ASLFREngine
from backend.app.core.cadr_engine import CADREngine
from backend.app.core.component_manager import ComponentManager
from backend.app.core.event_exchange import EventExchange
from backend.app.core.event_manager import EventManager
from backend.app.core.integration_engine import IntegrationEngine
from backend.app.core.policy_validator import PolicyValidator
from backend.app.core.rotation_coordinator import RotationCoordinator


@pytest.fixture
def integration_dependencies():
    component_manager = ComponentManager()
    policy_validator = PolicyValidator([])

    secret = b"x" * 32

    event_manager = EventManager(
        local_formation="primary",
        shared_secret=secret,
    )

    secondary_event_manager = EventManager(
        local_formation="secondary",
        shared_secret=secret,
    )

    event_exchange = EventExchange(
        primary_event_manager=event_manager,
        secondary_event_manager=secondary_event_manager,
    )

    aslfr_engine = ASLFREngine(
        component_manager,
        event_manager,
    )

    rotation_coordinator = RotationCoordinator()
    cadr_engine = CADREngine(policy_validator)

    return {
        "component_manager": component_manager,
        "aslfr_engine": aslfr_engine,
        "rotation_coordinator": rotation_coordinator,
        "event_manager": event_manager,
        "secondary_event_manager": secondary_event_manager,
        "event_exchange": event_exchange,
        "cadr_engine": cadr_engine,
        "policy_validator": policy_validator,
    }


def create_integration_engine(dependencies):
    return IntegrationEngine(**dependencies)


def create_test_event(event_manager):
    return event_manager.create_event(
        target_formation="secondary",
        layer_id=1,
        event_type="FAILOVER_SUCCESS",
        severity="HIGH",
        component_id="primary-firewall",
        payload={
            "replacement_component": "primary-firewall-standby",
            "recovery_outcome": "SUCCESS",
            "reason": "Test event propagation.",
        },
    )


def test_integration_engine_initializes_successfully(
    integration_dependencies,
):
    engine = create_integration_engine(integration_dependencies)

    assert isinstance(engine, IntegrationEngine)


def test_integration_engine_preserves_dependency_references(
    integration_dependencies,
):
    engine = create_integration_engine(integration_dependencies)

    for name, dependency in integration_dependencies.items():
        assert getattr(engine, name) is dependency


def test_integration_engine_rejects_missing_dependency(
    integration_dependencies,
):
    integration_dependencies["event_manager"] = None

    with pytest.raises(ValueError, match="event_manager"):
        create_integration_engine(integration_dependencies)


def test_integration_engine_rejects_invalid_module_interface(
    integration_dependencies,
):
    integration_dependencies["rotation_coordinator"] = object()

    with pytest.raises(
        ValueError,
        match="rotation_coordinator",
    ):
        create_integration_engine(integration_dependencies)


def test_integration_engine_rejects_mismatched_component_manager(
    integration_dependencies,
):
    another_component_manager = ComponentManager()

    integration_dependencies["aslfr_engine"] = ASLFREngine(
        another_component_manager,
        integration_dependencies["event_manager"],
    )

    with pytest.raises(
        ValueError,
        match="Component Manager instance",
    ):
        create_integration_engine(integration_dependencies)


def test_integration_engine_rejects_mismatched_policy_validator(
    integration_dependencies,
):
    another_policy_validator = PolicyValidator([])

    integration_dependencies["cadr_engine"] = CADREngine(
        another_policy_validator
    )

    with pytest.raises(
        ValueError,
        match="Policy Validator instance",
    ):
        create_integration_engine(integration_dependencies)


def test_integration_engine_rejects_invalid_event_formation(
    integration_dependencies,
):
    integration_dependencies["event_manager"].local_formation = "unknown"

    with pytest.raises(
        ValueError,
        match="Primary Event Manager",
    ):
        create_integration_engine(integration_dependencies)


def test_integration_engine_rejects_mismatched_event_manager(
    integration_dependencies,
):
    another_event_manager = EventManager(
        local_formation="primary",
        shared_secret=b"y" * 32,
    )

    integration_dependencies["aslfr_engine"] = ASLFREngine(
        integration_dependencies["component_manager"],
        another_event_manager,
    )

    with pytest.raises(
        ValueError,
        match="Event Manager instance",
    ):
        create_integration_engine(integration_dependencies)


def test_integration_engine_rejects_invalid_secondary_formation(
    integration_dependencies,
):
    integration_dependencies[
        "secondary_event_manager"
    ].local_formation = "unknown"

    with pytest.raises(
        ValueError,
        match="Secondary Event Manager",
    ):
        create_integration_engine(integration_dependencies)


def test_integration_engine_rejects_mismatched_primary_exchange_manager(
    integration_dependencies,
):
    another_primary = EventManager(
        local_formation="primary",
        shared_secret=b"x" * 32,
    )

    integration_dependencies["event_exchange"] = EventExchange(
        primary_event_manager=another_primary,
        secondary_event_manager=integration_dependencies[
            "secondary_event_manager"
        ],
    )

    with pytest.raises(
        ValueError,
        match="Primary Event Manager instance",
    ):
        create_integration_engine(integration_dependencies)


def test_integration_engine_rejects_mismatched_secondary_exchange_manager(
    integration_dependencies,
):
    another_secondary = EventManager(
        local_formation="secondary",
        shared_secret=b"x" * 32,
    )

    integration_dependencies["event_exchange"] = EventExchange(
        primary_event_manager=integration_dependencies["event_manager"],
        secondary_event_manager=another_secondary,
    )

    with pytest.raises(
        ValueError,
        match="Secondary Event Manager instance",
    ):
        create_integration_engine(integration_dependencies)


def test_integration_engine_rejects_mismatched_exchange_secrets(
    integration_dependencies,
):
    integration_dependencies[
        "secondary_event_manager"
    ].shared_secret = b"y" * 32

    with pytest.raises(
        ValueError,
        match="same prototype exchange secret",
    ):
        create_integration_engine(integration_dependencies)


def test_integration_engine_propagates_pending_events(
    integration_dependencies,
):
    engine = create_integration_engine(integration_dependencies)

    event = create_test_event(engine.event_manager)
    engine.aslfr_engine.outgoing_events.append(event)

    result = engine.propagate_pending_events()

    assert result["delivered"] == [event.event_id]
    assert result["failed"] == []

    assert event.event_id in engine.delivered_event_ids

    assert (
        event.event_id
        in engine.secondary_event_manager.received_events
    )


def test_integration_engine_does_not_redeliver_successful_events(
    integration_dependencies,
):
    engine = create_integration_engine(integration_dependencies)

    event = create_test_event(engine.event_manager)
    engine.aslfr_engine.outgoing_events.append(event)

    first_result = engine.propagate_pending_events()
    second_result = engine.propagate_pending_events()

    assert first_result["delivered"] == [event.event_id]
    assert second_result["delivered"] == []
    assert second_result["failed"] == []

    assert len(
        engine.secondary_event_manager.received_events
    ) == 1


def test_integration_engine_retains_failed_events_for_retry(
    integration_dependencies,
    monkeypatch,
):
    engine = create_integration_engine(integration_dependencies)

    event = create_test_event(engine.event_manager)
    engine.aslfr_engine.outgoing_events.append(event)

    original_deliver = engine.event_exchange.deliver

    def failed_delivery(_event):
        raise RuntimeError("Simulated delivery failure.")

    monkeypatch.setattr(
        engine.event_exchange,
        "deliver",
        failed_delivery,
    )

    failed_result = engine.propagate_pending_events()

    assert failed_result["delivered"] == []
    assert len(failed_result["failed"]) == 1

    assert event.event_id not in engine.delivered_event_ids
    assert event in engine.aslfr_engine.outgoing_events

    assert engine.event_delivery_errors[-1]["event_id"] == event.event_id

    # Restore delivery and retry the same event.
    monkeypatch.setattr(
        engine.event_exchange,
        "deliver",
        original_deliver,
    )

    retry_result = engine.propagate_pending_events()

    assert retry_result["delivered"] == [event.event_id]
    assert retry_result["failed"] == []

    assert event.event_id in engine.delivered_event_ids


@pytest.mark.parametrize(
    "invalid_event_id",
    [
        None,
        "",
        [],
        {},
    ],
)
def test_integration_engine_rejects_invalid_event_ids(
    integration_dependencies,
    invalid_event_id,
):
    engine = create_integration_engine(integration_dependencies)

    event = create_test_event(engine.event_manager)
    event.event_id = invalid_event_id

    engine.aslfr_engine.outgoing_events.append(event)

    result = engine.propagate_pending_events()

    assert result["delivered"] == []
    assert len(result["failed"]) == 1

    # The delivery tracker must remain unchanged for invalid identifiers.
    assert engine.delivered_event_ids == set()

    assert event in engine.aslfr_engine.outgoing_events
    assert len(engine.event_delivery_errors) == 1


def test_integration_engine_rejects_event_without_event_id(
    integration_dependencies,
):
    engine = create_integration_engine(integration_dependencies)

    malformed_event = object()
    engine.aslfr_engine.outgoing_events.append(malformed_event)

    result = engine.propagate_pending_events()

    assert result["delivered"] == []
    assert len(result["failed"]) == 1

    assert result["failed"][0]["event_id"] == "<missing>"
    assert malformed_event in engine.aslfr_engine.outgoing_events


def test_integration_engine_continues_after_malformed_event(
    integration_dependencies,
):
    engine = create_integration_engine(integration_dependencies)

    malformed_event = create_test_event(engine.event_manager)
    malformed_event.event_id = []

    valid_event = create_test_event(engine.event_manager)

    engine.aslfr_engine.outgoing_events.extend(
        [
            malformed_event,
            valid_event,
        ]
    )

    result = engine.propagate_pending_events()

    assert result["delivered"] == [valid_event.event_id]
    assert len(result["failed"]) == 1

    assert valid_event.event_id in engine.delivered_event_ids
    assert (
        valid_event.event_id
        in engine.secondary_event_manager.received_events
    )

    assert malformed_event in engine.aslfr_engine.outgoing_events


def test_concurrent_propagation_does_not_duplicate_delivery(
    integration_dependencies,
    monkeypatch,
):
    engine = create_integration_engine(integration_dependencies)

    event = create_test_event(engine.event_manager)
    engine.aslfr_engine.outgoing_events.append(event)

    original_deliver = engine.event_exchange.deliver

    delivery_started = Event()
    release_delivery = Event()
    second_call_started = Event()

    delivery_count = 0
    delivery_count_lock = Lock()

    results = []
    thread_errors = []

    def controlled_delivery(pending_event):
        nonlocal delivery_count

        with delivery_count_lock:
            delivery_count += 1

        delivery_started.set()

        if not release_delivery.wait(timeout=5):
            raise TimeoutError("Delivery release timed out.")

        return original_deliver(pending_event)

    monkeypatch.setattr(
        engine.event_exchange,
        "deliver",
        controlled_delivery,
    )

    def run_first_propagation():
        try:
            results.append(engine.propagate_pending_events())
        except Exception as exc:
            thread_errors.append(exc)

    def run_second_propagation():
        try:
            second_call_started.set()
            results.append(engine.propagate_pending_events())
        except Exception as exc:
            thread_errors.append(exc)

    first_thread = Thread(target=run_first_propagation)
    second_thread = Thread(target=run_second_propagation)

    first_thread.start()

    assert delivery_started.wait(timeout=5)

    second_thread.start()

    assert second_call_started.wait(timeout=5)

    release_delivery.set()

    first_thread.join(timeout=5)
    second_thread.join(timeout=5)

    assert not first_thread.is_alive()
    assert not second_thread.is_alive()

    assert thread_errors == []

    assert delivery_count == 1

    assert len(results) == 2

    assert sum(
        len(result["delivered"])
        for result in results
    ) == 1

    assert sum(
        len(result["failed"])
        for result in results
    ) == 0

    assert event.event_id in engine.delivered_event_ids

    assert len(
        engine.secondary_event_manager.received_events
    ) == 1


def test_integration_engine_accepts_valid_outbox_store(
    integration_dependencies,
    tmp_path,
):
    from backend.app.core.event_store import EventStore

    store = EventStore(tmp_path / "outbox.db")

    engine = IntegrationEngine(
        **integration_dependencies,
        outbox_store=store,
    )

    assert engine.outbox_store is store

    # Both engines must share the exact same store instance.
    assert engine.aslfr_engine.outbox_store is store


def test_integration_engine_rejects_invalid_outbox_store(
    integration_dependencies,
):
    with pytest.raises(
        ValueError,
        match="outbox_store",
    ):
        IntegrationEngine(
            **integration_dependencies,
            outbox_store=object(),
        )


def test_integration_engine_rejects_mismatched_outbox_stores(
    integration_dependencies,
    tmp_path,
):
    from backend.app.core.event_store import EventStore

    aslfr_store = EventStore(tmp_path / "aslfr-outbox.db")
    integration_store = EventStore(tmp_path / "integration-outbox.db")

    integration_dependencies["aslfr_engine"].outbox_store = aslfr_store

    with pytest.raises(
        ValueError,
        match="same outbox store instance",
    ):
        IntegrationEngine(
            **integration_dependencies,
            outbox_store=integration_store,
        )


def test_durable_outbox_persists_and_acknowledges_delivery(
    integration_dependencies,
    tmp_path,
):
    from backend.app.core.event_store import EventStore

    store = EventStore(tmp_path / "durable-outbox.db")
    engine = IntegrationEngine(
        **integration_dependencies,
        outbox_store=store,
    )

    event = create_test_event(engine.event_manager)
    engine.aslfr_engine.outgoing_events.append(event)

    result = engine.propagate_pending_events()

    assert result["delivered"] == [event.event_id]
    assert result["failed"] == []

    assert event.event_id in engine.delivered_event_ids
    assert store.get_pending_events() == []

    assert (
        event.event_id
        in engine.secondary_event_manager.received_events
    )


def test_durable_outbox_recovers_pending_event_after_engine_restart(
    integration_dependencies,
    tmp_path,
):
    from backend.app.core.event_store import EventStore

    store = EventStore(tmp_path / "restart-outbox.db")

    # Simulate an event persisted by the previous engine instance.
    event = create_test_event(
        integration_dependencies["event_manager"]
    )
    store.store_outgoing_event(event)

    # Construct a new engine with the same durable outbox.
    restarted_engine = IntegrationEngine(
        **integration_dependencies,
        outbox_store=store,
    )

    assert restarted_engine.aslfr_engine.outgoing_events.snapshot() == []

    result = restarted_engine.propagate_pending_events()

    assert result["delivered"] == [event.event_id]
    assert result["failed"] == []

    assert store.get_pending_events() == []

    assert (
        event.event_id
        in restarted_engine.secondary_event_manager.received_events
    )


def test_durable_outbox_schedules_retry_after_delivery_failure(
    integration_dependencies,
    tmp_path,
    monkeypatch,
):
    from datetime import datetime, timedelta, timezone

    from backend.app.core.event_store import EventStore

    store = EventStore(tmp_path / "retry-outbox.db")
    engine = IntegrationEngine(
        **integration_dependencies,
        outbox_store=store,
    )

    event = create_test_event(engine.event_manager)
    engine.aslfr_engine.outgoing_events.append(event)

    def failed_delivery(_event):
        raise RuntimeError("Simulated durable delivery failure.")

    monkeypatch.setattr(
        engine.event_exchange,
        "deliver",
        failed_delivery,
    )

    result = engine.propagate_pending_events()

    assert result["delivered"] == []
    assert len(result["failed"]) == 1

    assert result["failed"][0]["event_id"] == event.event_id

    # The failed event should become eligible after its first
    # one-second retry delay.
    future_time = datetime.now(timezone.utc) + timedelta(seconds=2)

    pending_events = store.get_pending_events(now=future_time)

    assert len(pending_events) == 1
    assert pending_events[0].event_id == event.event_id

def test_aslfr_failover_persists_event_before_propagation(
    integration_dependencies,
    tmp_path,
):
    from backend.app.core.component_manager import (
        ComponentRole,
        ComponentStatus,
        Formation,
        SecurityComponent,
    )
    from backend.app.core.event_store import EventStore

    component_manager = integration_dependencies["component_manager"]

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

    component_manager.register(active)
    component_manager.register(standby)

    store = EventStore(tmp_path / "failover-outbox.db")

    engine = IntegrationEngine(
        **integration_dependencies,
        outbox_store=store,
    )

    replacement = engine.aslfr_engine.failover(
        "primary_firewall",
        health_check=lambda component: True,
    )

    assert replacement.component_id == "primary_firewall_standby"

    # The event must already be durable before propagation begins.
    pending_events = store.get_pending_events()

    assert len(pending_events) == 1
    assert pending_events[0].event_type == "FAILOVER_SUCCESS"
    assert pending_events[0].component_id == "primary_firewall"

    # The event must also remain available in the outgoing queue.
    queued_events = engine.aslfr_engine.outgoing_events.snapshot()

    assert len(queued_events) == 1
    assert queued_events[0].event_id == pending_events[0].event_id

    # Persistence must not itself mark the event as delivered.
    assert engine.delivered_event_ids == set()
