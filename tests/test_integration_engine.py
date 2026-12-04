import pytest

from threading import Event, Lock, Thread

from backend.app.core.aslfr_engine import ASLFREngine
from backend.app.core.cadr_engine import CADREngine
from backend.app.core.component_manager import (
    ComponentManager,
    ComponentRole,
    ComponentStatus,
    Formation,
    SecurityComponent,
)
from backend.app.core.event_exchange import EventExchange
from backend.app.core.event_manager import EventManager
from backend.app.core.integration_engine import IntegrationEngine
from backend.app.core.policy_validator import PolicyValidator
from backend.app.core.rotation_coordinator import RotationCoordinator
from backend.app.core.cadr_engine import DefensiveStrategy
from backend.app.core.policy_validator import (
    PolicyRule,
    PolicyValidator,
)
from backend.app.core.event_store import EventStore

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


def test_integration_engine_inherits_aslfr_outbox_store(
    integration_dependencies,
    tmp_path,
):
    from backend.app.core.event_store import EventStore

    store = EventStore(tmp_path / "inherited-outbox.db")

    # Configure the durable store only on ASLFR.
    integration_dependencies["aslfr_engine"].outbox_store = store

    engine = IntegrationEngine(**integration_dependencies)

    # IntegrationEngine must inherit the exact same instance.
    assert engine.outbox_store is store
    assert engine.aslfr_engine.outbox_store is store

    # Verify that event delivery uses the inherited durable store.
    event = create_test_event(engine.event_manager)
    engine.aslfr_engine.outgoing_events.append(event)

    result = engine.propagate_pending_events()

    assert result["delivered"] == [event.event_id]
    assert result["failed"] == []
    assert store.get_pending_events() == []
    assert (
        event.event_id
        in engine.secondary_event_manager.received_events
    )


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

    # The failed event becomes eligible after its one-second retry delay.
    future_time = datetime.now(timezone.utc) + timedelta(seconds=2)

    pending_events = store.get_pending_events(now=future_time)

    assert len(pending_events) == 1
    assert pending_events[0].event_id == event.event_id


def test_lifecycle_status_reports_durable_outbox_counts_after_restart(
    integration_dependencies,
    tmp_path,
):
    from datetime import datetime, timezone

    from backend.app.core.aslfr_engine import ASLFREngine
    from backend.app.core.event_store import EventStore

    database_path = tmp_path / "lifecycle-outbox.db"

    first_store = EventStore(database_path)

    first_engine = IntegrationEngine(
        **integration_dependencies,
        outbox_store=first_store,
    )

    pending_event = create_test_event(first_engine.event_manager)
    delivered_event = create_test_event(first_engine.event_manager)

    first_store.store_outgoing_event(pending_event)
    first_store.store_outgoing_event(delivered_event)

    assert first_store.acknowledge_event(
        delivered_event.event_id
    ) is True

    assert first_store.record_delivery_failure(
        pending_event.event_id,
        "Temporary delivery failure",
        now=datetime.now(timezone.utc),
    ) is True

    # Reopen the same database using a new EventStore instance.
    second_store = EventStore(database_path)

    # Create fresh dependencies for the restarted engine.
    restarted_dependencies = dict(integration_dependencies)

    restarted_dependencies["aslfr_engine"] = ASLFREngine(
        component_manager=integration_dependencies["component_manager"],
        event_manager=integration_dependencies["event_manager"],
    )

    restarted_engine = IntegrationEngine(
        **restarted_dependencies,
        outbox_store=second_store,
    )

    # The new engine has no in-memory delivery history.
    assert restarted_engine.delivered_event_ids == set()

    status = restarted_engine.get_lifecycle_status()

    assert status["event_delivery"]["durable_outbox_enabled"] is True
    assert status["event_delivery"]["pending_durable_events"] == 1
    assert status["event_delivery"]["delivered_events"] == 1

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


def test_integration_engine_requests_successful_failover(
    integration_dependencies,
):
    engine = create_integration_engine(integration_dependencies)

    active = SecurityComponent(
        component_id="primary-firewall",
        layer_id=1,
        formation=Formation.PRIMARY,
        function="firewall",
        role=ComponentRole.ACTIVE,
        status=ComponentStatus.UNAVAILABLE,
        config_verified=True,
    )

    standby = SecurityComponent(
        component_id="primary-firewall-standby",
        layer_id=1,
        formation=Formation.PRIMARY,
        function="firewall",
        role=ComponentRole.STANDBY,
        status=ComponentStatus.HEALTHY,
        standby_for="primary-firewall",
        config_verified=True,
    )

    engine.component_manager.register(active)
    engine.component_manager.register(standby)


    manager = engine.component_manager

    active_before = manager.get_component_snapshot(
        active.component_id
    )

    standby_before = manager.get_component_snapshot(
        standby.component_id
    )

    assert active_before.component_generation == 0
    assert standby_before.component_generation == 0

    for original in (active, standby):

        current = manager.get_component(original.component_id)

        assert current == original
        assert current is not original

    replacement = engine.request_failover(
        "primary-firewall",
        health_check=lambda component: True,
    )

    # Obtain detached snapshots of the published registry state.

    published_active = manager.get_component(
        active.component_id
    )

    published_standby = manager.get_component(
        standby.component_id
    )

    active_after = manager.get_component_snapshot(
        active.component_id
    )

    standby_after = manager.get_component_snapshot(
        standby.component_id
    )

    # Validate the returned replacement identity and state.

    assert replacement.component_id == standby.component_id

    assert replacement == standby_after

    assert replacement.role == ComponentRole.ACTIVE

    assert replacement.status == ComponentStatus.HEALTHY

    assert replacement.standby_for is None

    assert replacement.config_verified is True

    # Validate the former active component.

    assert active_after.role == ComponentRole.STANDBY

    assert active_after.status == ComponentStatus.UNAVAILABLE

    assert active_after.standby_for == standby.component_id

    assert (
        active_after.config_verified
        is active_before.config_verified
    )

    # Both changed component generations advance once.

    assert (
        active_after.component_generation
        == active_before.component_generation + 1
    )

    assert (
        standby_after.component_generation
        == standby_before.component_generation + 1
    )

    # Recovery must preserve immutable component topology.

    for before, after in (
        (active_before, active_after),
        (standby_before, standby_after),
    ):

        assert after.component_id == before.component_id
        assert after.layer_id == before.layer_id
        assert after.formation == before.formation
        assert after.function == before.function

    # Changed registry objects must be independently
    # published instead of mutating the original references.

    assert published_active is not active

    assert published_standby is not standby

    assert published_active == active_after

    assert published_standby == standby_after

    assert active == active_before

    assert standby == standby_before

    # The returned replacement must not expose a mutable
    # reference to either the original or published object.

    assert replacement is not standby

    assert replacement is not published_standby

    # Confirmed recovery must not introduce uncertainty.

    manager.assert_recovery_unrestricted(
        active.component_id,
        standby.component_id,
    )

    assert manager._uncertain_recovery_components == set()

    # Deliberately modify the detached return value.
    # Authoritative registry snapshots must remain unchanged.

    replacement.status = ComponentStatus.COMPROMISED
    replacement.config_verified = False
    replacement.component_generation += 1

    assert replacement != standby_after

    assert (
        manager.get_component_snapshot(active.component_id)
        == active_after
    )

    assert (
        manager.get_component_snapshot(standby.component_id)
        == standby_after
    )

    current_active = manager.get_component(active.component_id)
    current_standby = manager.get_component(standby.component_id)

    assert current_active == published_active == active_after
    assert current_standby == published_standby == standby_after

    assert current_active is not published_active
    assert current_standby is not published_standby

    assert active == active_before

    assert standby == standby_before

def test_failover_holds_cadr_operation_lock(
    integration_dependencies,
    monkeypatch,
):
    engine = create_integration_engine(integration_dependencies)

    calls = {}

    def successful_failover(component_id, health_check):
        is_owned = engine._cadr_operation_lock._is_owned()

        calls["component_id"] = component_id
        calls["health_check"] = health_check
        calls["lock_owned"] = is_owned

        return "failover-success"

    monkeypatch.setattr(
        engine.aslfr_engine,
        "failover",
        successful_failover,
    )

    health_check = lambda component: True

    result = engine.request_failover(
        "primary-firewall",
        health_check=health_check,
    )

    assert result == "failover-success"
    assert calls["component_id"] == "primary-firewall"
    assert calls["health_check"] is health_check
    assert calls["lock_owned"] is True
    assert engine._cadr_operation_lock._is_owned() is False

@pytest.mark.parametrize(
    "component_id",
    [None, "", " ", " primary-firewall"],
)
def test_integration_engine_rejects_invalid_failover_component_id(
    integration_dependencies,
    component_id,
):
    engine = create_integration_engine(integration_dependencies)

    with pytest.raises(ValueError, match="component ID"):
        engine.request_failover(
            component_id,
            health_check=lambda component: True,
        )


def test_integration_engine_rejects_invalid_failover_health_check(
    integration_dependencies,
):
    engine = create_integration_engine(integration_dependencies)

    with pytest.raises(ValueError, match="health check"):
        engine.request_failover(
            "primary-firewall",
            health_check="not-callable",
        )


def test_integration_engine_preserves_aslfr_failover_failure(
    integration_dependencies,
    monkeypatch,
):
    engine = create_integration_engine(integration_dependencies)

    def failed_failover(*args, **kwargs):
        raise RuntimeError("ASLFR recovery failed.")

    monkeypatch.setattr(
        engine.aslfr_engine,
        "failover",
        failed_failover,
    )

    with pytest.raises(
        RuntimeError,
        match="ASLFR recovery failed",
    ):
        engine.request_failover(
            "primary-firewall",
            health_check=lambda component: True,
        )

def test_integration_engine_rotates_strategy_successfully(
    integration_dependencies,
    monkeypatch,
):
    engine = create_integration_engine(integration_dependencies)

    calls = {}

    def successful_rotation(
        current_strategy_id,
        target_strategy_id,
        health_check=None,
    ):
        calls["current"] = current_strategy_id
        calls["target"] = target_strategy_id
        calls["health_check"] = health_check
        return "rotation-success"

    monkeypatch.setattr(
        engine.cadr_engine,
        "rotate",
        successful_rotation,
    )

    health_check = lambda strategy: True

    result = engine.rotate_strategy(
        "primary-layer-1-a",
        "primary-layer-1-b",
        health_check=health_check,
    )

    assert result == "rotation-success"
    assert calls["current"] == "primary-layer-1-a"
    assert calls["target"] == "primary-layer-1-b"
    assert calls["health_check"] is health_check


@pytest.mark.parametrize(
    "current_strategy_id",
    [None, "", " ", " primary-layer-1-a"],
)
def test_integration_engine_rejects_invalid_current_strategy_id(
    integration_dependencies,
    current_strategy_id,
):
    engine = create_integration_engine(integration_dependencies)

    with pytest.raises(ValueError, match="current strategy ID"):
        engine.rotate_strategy(
            current_strategy_id,
            "primary-layer-1-b",
        )


@pytest.mark.parametrize(
    "target_strategy_id",
    [None, "", " ", " primary-layer-1-b"],
)
def test_integration_engine_rejects_invalid_target_strategy_id(
    integration_dependencies,
    target_strategy_id,
):
    engine = create_integration_engine(integration_dependencies)

    with pytest.raises(ValueError, match="target strategy ID"):
        engine.rotate_strategy(
            "primary-layer-1-a",
            target_strategy_id,
        )


def test_integration_engine_rejects_identical_strategy_ids(
    integration_dependencies,
):
    engine = create_integration_engine(integration_dependencies)

    with pytest.raises(ValueError, match="must be different"):
        engine.rotate_strategy(
            "primary-layer-1-a",
            "primary-layer-1-a",
        )

def test_integration_engine_rejects_missing_rotation_health_check(
    integration_dependencies,
):
    engine = create_integration_engine(integration_dependencies)

    with pytest.raises(ValueError, match="Health check"):
        engine.rotate_strategy(
            "primary-layer-1-a",
            "primary-layer-1-b",
        )

def test_integration_engine_rejects_invalid_rotation_health_check(
    integration_dependencies,
):
    engine = create_integration_engine(integration_dependencies)

    with pytest.raises(ValueError, match="Health check"):
        engine.rotate_strategy(
            "primary-layer-1-a",
            "primary-layer-1-b",
            health_check="not-callable",
        )


def test_integration_engine_preserves_cadr_rotation_failure(
    integration_dependencies,
    monkeypatch,
):
    engine = create_integration_engine(integration_dependencies)

    def failed_rotation(*args, **kwargs):
        raise RuntimeError("CADR strategy rotation failed.")

    monkeypatch.setattr(
        engine.cadr_engine,
        "rotate",
        failed_rotation,
    )

    with pytest.raises(
        RuntimeError,
        match="CADR strategy rotation failed",
    ):
        engine.rotate_strategy(
            "primary-layer-1-a",
            "primary-layer-1-b",
            health_check=lambda strategy: True,
        )

@pytest.mark.parametrize(
    "formation",
    ["primary", "secondary"],
)
def test_integration_engine_advances_formation(
    integration_dependencies,
    formation,
):
    engine = create_integration_engine(integration_dependencies)

    initial_state = engine.rotation_coordinator.get_state(formation)
    initial_index = initial_state.current_index

    result = engine.advance_formation(formation)

    updated_state = engine.rotation_coordinator.get_state(formation)

    assert result == updated_state.current_layer
    assert updated_state.current_index == (
        initial_index + 1
    ) % len(updated_state.layer_sequence)


@pytest.mark.parametrize(
    "formation",
    [None, "", "unknown", "PRIMARY", 1],
)
def test_integration_engine_rejects_invalid_formation_advance(
    integration_dependencies,
    formation,
):
    engine = create_integration_engine(integration_dependencies)

    with pytest.raises(
        ValueError,
        match="Formation must be",
    ):
        engine.advance_formation(formation)


def test_integration_engine_advances_formations_independently(
    integration_dependencies,
):
    engine = create_integration_engine(integration_dependencies)

    primary_initial = engine.rotation_coordinator.get_state("primary")
    secondary_initial = engine.rotation_coordinator.get_state("secondary")

    primary_initial_index = primary_initial.current_index
    secondary_initial_index = secondary_initial.current_index

    engine.advance_formation("primary")

    primary_updated = engine.rotation_coordinator.get_state("primary")
    secondary_updated = engine.rotation_coordinator.get_state("secondary")

    assert primary_updated.current_index == (
        primary_initial_index + 1
    ) % len(primary_updated.layer_sequence)

    assert secondary_updated.current_index == secondary_initial_index

def test_integration_engine_reports_lifecycle_status(
    integration_dependencies,
):
    engine = create_integration_engine(integration_dependencies)

    status = engine.get_lifecycle_status()

    assert "components" in status
    assert "aslfr" in status
    assert "cadr" in status
    assert "formations" in status
    assert "event_delivery" in status

    assert status["components"]["total"] == 0

    assert status["aslfr"]["recovery_attempts"] == 0
    assert status["aslfr"]["outgoing_events"] == 0

    assert status["cadr"]["registered_strategies"] == 0
    assert status["cadr"]["rotation_attempts"] == 0

    assert set(status["formations"]) == {
        "primary",
        "secondary",
    }

    assert status["event_delivery"]["delivered_events"] == 0
    assert status["event_delivery"]["delivery_failures"] == 0

def test_integration_engine_reports_component_counts(
    integration_dependencies,
):
    engine = create_integration_engine(integration_dependencies)

    components = engine.component_manager

    components.register(
        SecurityComponent(
            component_id="primary-active",
            layer_id=1,
            formation=Formation.PRIMARY,
            function="firewall",
            role=ComponentRole.ACTIVE,
            status=ComponentStatus.HEALTHY,
        )
    )

    components.register(
        SecurityComponent(
            component_id="primary-standby",
            layer_id=1,
            formation=Formation.PRIMARY,
            function="firewall",
            role=ComponentRole.STANDBY,
            status=ComponentStatus.HEALTHY,
            standby_for="primary-active",
        )
    )

    status = engine.get_lifecycle_status()
    component_status = status["components"]

    assert component_status["total"] == 2
    assert component_status["by_role"] == {
        "active": 1,
        "standby": 1,
    }
    assert component_status["by_status"] == {
        "healthy": 2,
    }
    assert component_status["by_formation"] == {
        "primary": 2,
    }

def test_integration_engine_returns_independent_formation_snapshots(
    integration_dependencies,
):
    engine = create_integration_engine(integration_dependencies)

    status = engine.get_lifecycle_status()

    original_layer = (
        engine.rotation_coordinator
        .get_state("primary")
        .current_layer
    )

    status["formations"]["primary"]["current_layer"] = 99

    updated_layer = (
        engine.rotation_coordinator
        .get_state("primary")
        .current_layer
    )

    assert updated_layer == original_layer

def test_integration_engine_reports_cadr_strategy_counts(
    integration_dependencies,
):
    engine = create_integration_engine(integration_dependencies)

    engine.cadr_engine.register_strategy(
        DefensiveStrategy(
            strategy_id="primary-layer-1-a",
            layer_id=1,
            formation=Formation.PRIMARY,
            enforcement_method="firewall",
            parameters={},
            verified=True,
        )
    )

    engine.cadr_engine.register_strategy(
        DefensiveStrategy(
            strategy_id="primary-layer-1-b",
            layer_id=1,
            formation=Formation.PRIMARY,
            enforcement_method="firewall",
            parameters={},
            verified=True,
        )
    )

    status = engine.get_lifecycle_status()

    assert status["cadr"]["registered_strategies"] == 2
    assert status["cadr"]["active_strategies"] == {}
    assert status["cadr"]["rotation_attempts"] == 0
    assert status["cadr"]["successful_rotations"] == 0

def test_integration_engine_reports_active_strategy_assignments(
    integration_dependencies,
):
    engine = create_integration_engine(integration_dependencies)

    policy_validator = PolicyValidator([
        PolicyRule(
            formation="primary",
            layer_id=1,
            allowed_enforcement_methods={"SECURE_GATEWAY"},
            required_parameters={"session_validation"},
            forbidden_parameters=set(),
        ),
    ])

    engine.policy_validator = policy_validator
    engine.cadr_engine.policy_validator = policy_validator

    engine.cadr_engine.register_strategy(
        DefensiveStrategy(
            strategy_id="primary-layer-1-a",
            layer_id=1,
            formation=Formation.PRIMARY,
            enforcement_method="SECURE_GATEWAY",
            parameters={"session_validation": True},
            verified=True,
        )
    )

    engine.cadr_engine.activate_initial_strategy(
        "primary-layer-1-a"
    )

    status = engine.get_lifecycle_status()

    assert status["cadr"]["registered_strategies"] == 1
    assert status["cadr"]["active_strategies"] == {
        "primary:1": "primary-layer-1-a",
    }

def test_integration_engine_reports_successful_rotation_history(
    integration_dependencies,
):
    engine = create_integration_engine(integration_dependencies)

    policy_validator = PolicyValidator([
        PolicyRule(
            formation="primary",
            layer_id=1,
            allowed_enforcement_methods={"SECURE_GATEWAY"},
            required_parameters={"session_validation"},
            forbidden_parameters=set(),
        ),
    ])

    engine.policy_validator = policy_validator
    engine.cadr_engine.policy_validator = policy_validator

    for strategy_id in (
        "primary-layer-1-a",
        "primary-layer-1-b",
    ):
        engine.cadr_engine.register_strategy(
            DefensiveStrategy(
                strategy_id=strategy_id,
                layer_id=1,
                formation=Formation.PRIMARY,
                enforcement_method="SECURE_GATEWAY",
                parameters={"session_validation": True},
                verified=True,
            )
        )

    engine.cadr_engine.activate_initial_strategy(
        "primary-layer-1-a"
    )

    engine.rotate_strategy(
        "primary-layer-1-a",
        "primary-layer-1-b",
        health_check=lambda strategy: True,
    )

    status = engine.get_lifecycle_status()

    assert status["cadr"]["rotation_attempts"] == 1
    assert status["cadr"]["successful_rotations"] == 1
    assert status["cadr"]["active_strategies"] == {
        "primary:1": "primary-layer-1-b",
    }

def test_integration_engine_reports_failed_rotation_history(
    integration_dependencies,
):
    engine = create_integration_engine(integration_dependencies)

    policy_validator = PolicyValidator([
        PolicyRule(
            formation="primary",
            layer_id=1,
            allowed_enforcement_methods={"SECURE_GATEWAY"},
            required_parameters={"session_validation"},
            forbidden_parameters=set(),
        ),
    ])

    engine.policy_validator = policy_validator
    engine.cadr_engine.policy_validator = policy_validator

    for strategy_id in (
        "primary-layer-1-a",
        "primary-layer-1-b",
    ):
        engine.cadr_engine.register_strategy(
            DefensiveStrategy(
                strategy_id=strategy_id,
                layer_id=1,
                formation=Formation.PRIMARY,
                enforcement_method="SECURE_GATEWAY",
                parameters={"session_validation": True},
                verified=True,
            )
        )

    engine.cadr_engine.activate_initial_strategy(
        "primary-layer-1-a"
    )

    def failed_health_check(strategy):
        return False

    with pytest.raises(
        RuntimeError,
        match="health",
    ):
        engine.rotate_strategy(
            "primary-layer-1-a",
            "primary-layer-1-b",
            health_check=failed_health_check,
        )

    status = engine.get_lifecycle_status()

    assert status["cadr"]["rotation_attempts"] == 1
    assert status["cadr"]["successful_rotations"] == 0
    assert status["cadr"]["active_strategies"] == {
        "primary:1": "primary-layer-1-a",
    }

def test_integration_engine_reports_recovery_journal_records(
    integration_dependencies,
    tmp_path,
):
    store = EventStore(str(tmp_path / "recovery.db"))

    dependencies = integration_dependencies
    dependencies["component_manager"].event_store = store
    dependencies["aslfr_engine"].recovery_store = store

    engine = create_integration_engine(dependencies)

    created = store.create_recovery_record(
        recovery_id="recovery-test-001",
        active_component_id="primary-active",
        standby_component_id="primary-standby",
        formation="primary",
        layer_id=1,
        previous_status="unavailable",
        reason="Lifecycle reporting test.",
    )

    assert created is True

    status = engine.get_lifecycle_status()

    assert status["aslfr"]["recovery_journal_enabled"] is True
    assert status["aslfr"]["recovery_journal_records"] == 1


def test_integration_engine_reports_outgoing_aslfr_events(
    integration_dependencies,
):
    engine = create_integration_engine(integration_dependencies)

    engine.component_manager.register(
        SecurityComponent(
            component_id="primary-active",
            layer_id=1,
            formation=Formation.PRIMARY,
            function="firewall",
            role=ComponentRole.ACTIVE,
            status=ComponentStatus.UNAVAILABLE,
            config_verified=True,
        )
    )

    engine.component_manager.register(
        SecurityComponent(
            component_id="primary-standby",
            layer_id=1,
            formation=Formation.PRIMARY,
            function="firewall",
            role=ComponentRole.STANDBY,
            status=ComponentStatus.HEALTHY,
            standby_for="primary-active",
            config_verified=True,
        )
    )

    engine.request_failover(
        "primary-active",
        health_check=lambda component: True,
    )

    status = engine.get_lifecycle_status()

    assert status["aslfr"]["recovery_attempts"] == 1
    assert status["aslfr"]["outgoing_events"] == 1



def test_suricata_telemetry_reaches_secondary_through_durable_outbox(
    integration_dependencies,
    tmp_path,
):
    import json
    from datetime import datetime, timezone

    from backend.app.core.component_manager import (
        ComponentRole,
        ComponentStatus,
        Formation,
        SecurityComponent,
    )
    from backend.app.core.event_store import EventStore
    from backend.app.core.suricata_adapter import SuricataTelemetryAdapter

    store = EventStore(tmp_path / "suricata-propagation.db")
    component_manager = integration_dependencies["component_manager"]

    component_manager.register(
        SecurityComponent(
            component_id="L1-PRIMARY-ACTIVE",
            layer_id=1,
            formation=Formation.PRIMARY,
            function="external_perimeter_defense",
            role=ComponentRole.ACTIVE,
            status=ComponentStatus.HEALTHY,
            config_verified=True,
        )
    )

    engine = IntegrationEngine(
        **integration_dependencies,
        outbox_store=store,
    )

    adapter = SuricataTelemetryAdapter(
        event_manager=engine.event_manager,
        event_store=store,
        component_manager=component_manager,
        sensor_id="suricata-primary-01",
        component_id="L1-PRIMARY-ACTIVE",
    )

    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": "alert",
        "src_ip": "192.0.2.10",
        "src_port": 45000,
        "dest_ip": "198.51.100.20",
        "dest_port": 443,
        "proto": "TCP",
        "flow_id": 123456789,
        "alert": {
            "signature_id": 100001,
            "signature": "Test suspicious connection",
            "category": "Attempted Information Leak",
            "severity": 2,
        },
    }

    eve_file = tmp_path / "eve.json"
    eve_file.write_text(json.dumps(record) + "\n", encoding="utf-8")

    ingestion = adapter.ingest_file(eve_file)

    assert ingestion["events_created"] == 1
    assert engine.aslfr_engine.outgoing_events.snapshot() == []

    pending = store.get_pending_events()
    assert len(pending) == 1

    event_id = pending[0].event_id

    propagation = engine.propagate_pending_events()

    assert propagation["delivered"] == [event_id]
    assert propagation["failed"] == []
    assert event_id in engine.secondary_event_manager.received_events
    assert store.get_pending_events() == []
    assert engine.aslfr_engine.outgoing_events.snapshot() == []


def test_suricata_telemetry_retries_after_delivery_failure(
    integration_dependencies,
    tmp_path,
    monkeypatch,
):
    import json
    from datetime import datetime, timedelta, timezone

    from backend.app.core.component_manager import (
        ComponentRole,
        ComponentStatus,
        Formation,
        SecurityComponent,
    )
    from backend.app.core.event_store import EventStore
    from backend.app.core.suricata_adapter import SuricataTelemetryAdapter

    store = EventStore(tmp_path / "suricata-retry.db")
    component_manager = integration_dependencies["component_manager"]

    component_manager.register(
        SecurityComponent(
            component_id="L1-PRIMARY-ACTIVE",
            layer_id=1,
            formation=Formation.PRIMARY,
            function="external_perimeter_defense",
            role=ComponentRole.ACTIVE,
            status=ComponentStatus.HEALTHY,
            config_verified=True,
        )
    )

    engine = IntegrationEngine(
        **integration_dependencies,
        outbox_store=store,
    )

    adapter = SuricataTelemetryAdapter(
        event_manager=engine.event_manager,
        event_store=store,
        component_manager=component_manager,
        sensor_id="suricata-primary-01",
        component_id="L1-PRIMARY-ACTIVE",
    )

    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": "alert",
        "src_ip": "192.0.2.10",
        "src_port": 45000,
        "dest_ip": "198.51.100.20",
        "dest_port": 443,
        "proto": "TCP",
        "flow_id": 987654321,
        "alert": {
            "signature_id": 100002,
            "signature": "Test retry connection",
            "category": "Attempted Information Leak",
            "severity": 2,
        },
    }

    eve_file = tmp_path / "retry-eve.json"
    eve_file.write_text(json.dumps(record) + "\n", encoding="utf-8")

    ingestion = adapter.ingest_file(eve_file)
    assert ingestion["events_created"] == 1
    assert engine.aslfr_engine.outgoing_events.snapshot() == []

    pending_before = store.get_pending_events()
    assert len(pending_before) == 1
    event_id = pending_before[0].event_id

    original_deliver = engine.event_exchange.deliver

    def fail_delivery(_event):
        raise RuntimeError("Injected telemetry delivery failure.")

    monkeypatch.setattr(
        engine.event_exchange,
        "deliver",
        fail_delivery,
    )

    failed = engine.propagate_pending_events()

    assert failed["delivered"] == []
    assert len(failed["failed"]) == 1
    assert failed["failed"][0]["event_id"] == event_id
    assert len(store.get_pending_events(
        now=datetime.now(timezone.utc) + timedelta(seconds=2)
    )) == 1

    monkeypatch.setattr(
        engine.event_exchange,
        "deliver",
        original_deliver,
    )

    # Simulate an engine restart while retaining the durable SQLite outbox.
    restarted_engine = IntegrationEngine(
        **integration_dependencies,
        outbox_store=store,
    )

    original_get_pending = store.get_pending_events
    retry_time = datetime.now(timezone.utc) + timedelta(seconds=2)

    monkeypatch.setattr(
        store,
        "get_pending_events",
        lambda: original_get_pending(now=retry_time),
    )

    retried = restarted_engine.propagate_pending_events()

    monkeypatch.setattr(
        store,
        "get_pending_events",
        original_get_pending,
    )

    assert retried["delivered"] == [event_id]
    assert retried["failed"] == []
    assert event_id in engine.secondary_event_manager.received_events
    assert store.get_pending_events(
        now=retry_time + timedelta(seconds=2)
    ) == []
    assert engine.aslfr_engine.outgoing_events.snapshot() == []
