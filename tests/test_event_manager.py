import pytest
from backend.app.core.event_store import EventStore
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


def test_duplicate_event_is_idempotently_accepted():
    receiver = EventManager("secondary", TEST_SECRET)
    event = create_test_event()

    assert receiver.receive_event(event) is True
    assert receiver.receive_event(event) is True

    assert len(receiver.received_events) == 1
    assert len(receiver.received_event_fingerprints) == 1


def test_duplicate_event_with_different_content_is_rejected():
    receiver = EventManager("secondary", TEST_SECRET)

    event = create_test_event()
    assert receiver.receive_event(event) is True

    modified_event = create_test_event()
    modified_event.event_id = event.event_id
    modified_event.payload["status"] = "healthy"
    modified_event.signature = EventManager(
        "primary", TEST_SECRET
    )._calculate_signature(modified_event)

    with pytest.raises(ValueError, match="different content"):
        receiver.receive_event(modified_event)

    assert len(receiver.received_events) == 1


def test_invalid_signature_on_duplicate_event_is_rejected():
    receiver = EventManager("secondary", TEST_SECRET)
    event = create_test_event()

    assert receiver.receive_event(event) is True

    event.signature = "0" * 64

    with pytest.raises(ValueError, match="authentication failed"):
        receiver.receive_event(event)

    assert len(receiver.received_events) == 1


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


def test_mutating_original_event_after_acceptance_does_not_change_stored_event():
    receiver = EventManager("secondary", TEST_SECRET)
    event = create_test_event()

    receiver.receive_event(event)

    stored_event = receiver.received_events[event.event_id]

    event.event_type = "MODIFIED_EVENT"
    event.payload["status"] = "healthy"

    assert stored_event.event_type == "COMPONENT_COMPROMISED"
    assert stored_event.payload["status"] == "compromised"


def test_nested_payload_is_protected_after_acceptance():
    receiver = EventManager("secondary", TEST_SECRET)
    sender = EventManager("primary", TEST_SECRET)

    event = sender.create_event(
        target_formation="secondary",
        layer_id=1,
        event_type="TEST_EVENT",
        severity="HIGH",
        component_id="test-component",
        payload={
            "details": {
                "status": "compromised",
                "indicators": ["indicator-1", "indicator-2"],
            }
        },
    )

    receiver.receive_event(event)

    stored = receiver.received_events[event.event_id]

    event.payload["details"]["status"] = "healthy"
    event.payload["details"]["indicators"].append("indicator-3")

    assert stored.payload["details"]["status"] == "compromised"
    assert stored.payload["details"]["indicators"] == (
        "indicator-1",
        "indicator-2",
    )


def test_stored_event_fields_are_immutable():
    receiver = EventManager("secondary", TEST_SECRET)
    event = create_test_event()

    receiver.receive_event(event)

    stored = receiver.received_events[event.event_id]

    with pytest.raises(AttributeError):
        stored.event_type = "MODIFIED_EVENT"


def test_stored_payload_is_immutable():
    receiver = EventManager("secondary", TEST_SECRET)
    event = create_test_event()

    receiver.receive_event(event)

    stored = receiver.received_events[event.event_id]

    with pytest.raises(TypeError):
        stored.payload["status"] = "healthy"


def test_received_events_mapping_is_read_only():
    receiver = EventManager("secondary", TEST_SECRET)
    event = create_test_event()

    receiver.receive_event(event)

    with pytest.raises(TypeError):
        receiver.received_events["injected-event"] = event


def test_received_event_fingerprints_mapping_is_read_only():
    receiver = EventManager("secondary", TEST_SECRET)
    event = create_test_event()

    receiver.receive_event(event)

    with pytest.raises(TypeError):
        receiver.received_event_fingerprints["injected-event"] = "fake-fingerprint"

def test_valid_event_is_persisted_in_durable_inbox(tmp_path):
    store = EventStore(tmp_path / "events.db")
    receiver = EventManager(
        "secondary",
        TEST_SECRET,
        event_store=store,
    )
    event = create_test_event()

    assert receiver.receive_event(event) is True

    stored = store.get_received_event(event.event_id)

    assert stored is not None
    stored_event, fingerprint = stored
    assert stored_event.event_id == event.event_id
    assert fingerprint == receiver.received_event_fingerprints[event.event_id]


def test_duplicate_event_is_accepted_after_receiver_restart(tmp_path):
    database_path = tmp_path / "events.db"
    event = create_test_event()

    first_store = EventStore(database_path)
    first_receiver = EventManager(
        "secondary",
        TEST_SECRET,
        event_store=first_store,
    )

    assert first_receiver.receive_event(event) is True

    # Simulate a receiver restart by creating a new store and receiver.
    second_store = EventStore(database_path)
    second_receiver = EventManager(
        "secondary",
        TEST_SECRET,
        event_store=second_store,
    )

    assert second_receiver.receive_event(event) is True
    assert event.event_id in second_receiver.received_events

    stored = second_store.get_received_event(event.event_id)
    assert stored is not None


def test_invalid_signature_is_not_persisted(tmp_path):
    store = EventStore(tmp_path / "events.db")
    receiver = EventManager(
        "secondary",
        TEST_SECRET,
        event_store=store,
    )
    event = create_test_event()
    event.signature = "0" * 64

    with pytest.raises(ValueError, match="authentication failed"):
        receiver.receive_event(event)

    assert store.get_received_event(event.event_id) is None
    assert event.event_id not in receiver.received_events


def test_conflicting_event_id_is_rejected_after_receiver_restart(tmp_path):
    database_path = tmp_path / "events.db"

    first_store = EventStore(database_path)
    first_receiver = EventManager(
        "secondary",
        TEST_SECRET,
        event_store=first_store,
    )

    original_event = create_test_event()
    assert first_receiver.receive_event(original_event) is True

    # Reopen the durable inbox with a new receiver.
    second_store = EventStore(database_path)
    second_receiver = EventManager(
        "secondary",
        TEST_SECRET,
        event_store=second_store,
    )

    conflicting_event = create_test_event()
    conflicting_event.event_id = original_event.event_id
    conflicting_event.signature = EventManager(
        "primary",
        TEST_SECRET,
    )._calculate_signature(conflicting_event)

    with pytest.raises(ValueError, match="different content"):
        second_receiver.receive_event(conflicting_event)

    stored = second_store.get_received_event(original_event.event_id)
    assert stored is not None
    assert stored[0].payload == original_event.payload

def test_durable_duplicate_is_accepted_after_timestamp_expiry(
    tmp_path,
    monkeypatch,
):
    from backend.app.core import event_manager as event_manager_module

    database_path = tmp_path / "events.db"
    event = create_test_event()

    first_store = EventStore(database_path)
    first_receiver = EventManager(
        "secondary",
        TEST_SECRET,
        max_clock_skew_seconds=30,
        event_store=first_store,
    )

    assert first_receiver.receive_event(event) is True

    # Simulate a later time after the event's freshness window.
    original_datetime = event_manager_module.datetime

    class FutureDateTime(original_datetime):
        @classmethod
        def now(cls, tz=None):
            return original_datetime.now(tz) + timedelta(seconds=10)

    monkeypatch.setattr(
        event_manager_module,
        "datetime",
        FutureDateTime,
    )

    second_store = EventStore(database_path)
    second_receiver = EventManager(
        "secondary",
        TEST_SECRET,
        max_clock_skew_seconds=1,
        event_store=second_store,
    )

    # An authenticated, previously accepted event remains idempotent.
    assert second_receiver.receive_event(event) is True
    assert event.event_id in second_receiver.received_events
