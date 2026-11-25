
import pytest

from datetime import datetime, timedelta, timezone

from backend.app.core.event_manager import EventManager


TEST_SECRET = b"v" * 32


def create_test_event():
    sender = EventManager("primary", TEST_SECRET)

    return sender.create_event(
        target_formation="secondary",
        layer_id=1,
        event_type="COMPONENT_COMPROMISED",
        severity="CRITICAL",
        component_id="primary-firewall-01",
        payload={"status": "compromised"},
    )


def test_valid_event_is_accepted():
    receiver = EventManager("secondary", TEST_SECRET)
    event = create_test_event()

    assert receiver.receive_event(event) is True
    assert event.event_id in receiver.received_events


def test_modified_payload_is_rejected():
    receiver = EventManager("secondary", TEST_SECRET)
    event = create_test_event()

    event.payload["status"] = "healthy"

    with pytest.raises(ValueError):
        receiver.receive_event(event)


def test_duplicate_event_is_rejected():
    receiver = EventManager("secondary", TEST_SECRET)
    event = create_test_event()

    assert receiver.receive_event(event) is True

    with pytest.raises(ValueError):
        receiver.receive_event(event)


def test_wrong_destination_is_rejected():
    sender = EventManager("primary", TEST_SECRET)
    receiver = EventManager("primary", TEST_SECRET)

    event = sender.create_event(
        target_formation="secondary",
        layer_id=1,
        event_type="TEST_EVENT",
        severity="HIGH",
        component_id="test-component",
    )

    with pytest.raises(ValueError):
        receiver.receive_event(event)

    assert event.event_id not in receiver.received_events


def test_expired_event_is_rejected():
    receiver = EventManager("secondary", TEST_SECRET)
    event = create_test_event()

    old_timestamp = datetime.now(timezone.utc) - timedelta(minutes=10)
    event.timestamp = old_timestamp.isoformat()

    with pytest.raises(ValueError):
        receiver.receive_event(event)


def test_invalid_signature_is_rejected():
    receiver = EventManager("secondary", TEST_SECRET)
    event = create_test_event()

    event.signature = "0" * 64

    with pytest.raises(ValueError):
        receiver.receive_event(event)


def test_invalid_layer_id_is_rejected():
    receiver = EventManager("secondary", TEST_SECRET)
    event = create_test_event()

    event.layer_id = 9

    with pytest.raises(ValueError):
        receiver.receive_event(event)


def test_same_source_and_target_formation_is_rejected():
    receiver = EventManager("secondary", TEST_SECRET)
    event = create_test_event()

    event.source_formation = "secondary"

    with pytest.raises(ValueError):
        receiver.receive_event(event)


def test_weak_shared_secret_is_rejected():
    with pytest.raises(ValueError):
        EventManager("primary", b"weak-secret")

