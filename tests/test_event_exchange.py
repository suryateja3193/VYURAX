
import pytest

from backend.app.core.event_exchange import EventExchange
from backend.app.core.event_manager import EventManager


@pytest.fixture
def event_managers():
    secret = b"x" * 32

    primary = EventManager(
        local_formation="primary",
        shared_secret=secret,
    )

    secondary = EventManager(
        local_formation="secondary",
        shared_secret=secret,
    )

    return primary, secondary


@pytest.fixture
def event_exchange(event_managers):
    primary, secondary = event_managers

    return EventExchange(
        primary_event_manager=primary,
        secondary_event_manager=secondary,
    )


def create_test_event(event_manager, target):
    return event_manager.create_event(
        target_formation=target,
        layer_id=1,
        event_type="FAILOVER_SUCCESS",
        severity="HIGH",
        component_id="primary-firewall",
        payload={"recovery_outcome": "SUCCESS"},
    )


def test_event_exchange_initializes_successfully(event_exchange):
    assert isinstance(event_exchange, EventExchange)


def test_primary_event_is_delivered_to_secondary(
    event_managers,
    event_exchange,
):
    primary, secondary = event_managers

    event = create_test_event(primary, "secondary")

    assert event_exchange.deliver(event) is True
    assert event.event_id in secondary.received_events
    assert event.event_id not in primary.received_events


def test_secondary_event_is_delivered_to_primary(
    event_managers,
    event_exchange,
):
    primary, secondary = event_managers

    event = create_test_event(secondary, "primary")

    assert event_exchange.deliver(event) is True
    assert event.event_id in primary.received_events
    assert event.event_id not in secondary.received_events


def test_duplicate_event_delivery_is_idempotently_accepted(
    event_managers,
    event_exchange,
):
    primary, secondary = event_managers

    event = create_test_event(primary, "secondary")

    assert event_exchange.deliver(event) is True
    assert event_exchange.deliver(event) is True

    assert len(secondary.received_events) == 1
    assert event.event_id in secondary.received_events


def test_invalid_event_object_is_rejected(event_exchange):
    with pytest.raises(ValueError, match="Invalid security event"):
        event_exchange.deliver(object())


def test_invalid_source_formation_is_rejected(event_exchange):
    primary, _ = event_exchange.primary_event_manager, (
        event_exchange.secondary_event_manager
    )

    event = create_test_event(primary, "secondary")
    event.source_formation = "unknown"

    with pytest.raises(ValueError, match="source formation"):
        event_exchange.deliver(event)


def test_invalid_destination_formation_is_rejected(
    event_exchange,
):
    primary = event_exchange.primary_event_manager

    event = create_test_event(primary, "secondary")
    event.target_formation = "unknown"

    with pytest.raises(ValueError, match="target formation"):
        event_exchange.deliver(event)


def test_tampered_event_is_rejected(
    event_managers,
    event_exchange,
):
    primary, _ = event_managers

    event = create_test_event(primary, "secondary")
    event.payload["recovery_outcome"] = "COMPROMISED"

    with pytest.raises(ValueError, match="authentication failed"):
        event_exchange.deliver(event)


def test_mismatched_secrets_are_rejected():
    primary = EventManager(
        local_formation="primary",
        shared_secret=b"x" * 32,
    )

    secondary = EventManager(
        local_formation="secondary",
        shared_secret=b"y" * 32,
    )

    with pytest.raises(ValueError, match="same prototype exchange secret"):
        EventExchange(primary, secondary)


def test_incorrect_primary_manager_is_rejected():
    secondary = EventManager(
        local_formation="secondary",
        shared_secret=b"x" * 32,
    )

    another_secondary = EventManager(
        local_formation="secondary",
        shared_secret=b"x" * 32,
    )

    with pytest.raises(ValueError, match="Primary Event Manager"):
        EventExchange(another_secondary, secondary)


def test_incorrect_secondary_manager_is_rejected():
    primary = EventManager(
        local_formation="primary",
        shared_secret=b"x" * 32,
    )

    another_primary = EventManager(
        local_formation="primary",
        shared_secret=b"x" * 32,
    )

    with pytest.raises(ValueError, match="Secondary Event Manager"):
        EventExchange(primary, another_primary)

