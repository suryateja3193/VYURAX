import pytest
from datetime import datetime, timedelta, timezone
from backend.app.core.event_manager import EventManager
from backend.app.core.event_store import EventStore


TEST_SECRET = b"VYURAX_TEST_SECRET_32_BYTES_LONG!!"


@pytest.fixture
def event_store(tmp_path):
    database_path = tmp_path / "vyurax_test.db"
    return EventStore(database_path)


@pytest.fixture
def security_event():
    sender = EventManager("primary", TEST_SECRET)

    return sender.create_event(
        target_formation="secondary",
        layer_id=1,
        event_type="FAILOVER_SUCCESS",
        severity="HIGH",
        component_id="primary-firewall",
        payload={
            "replacement_component": "primary-firewall-standby",
            "recovery_outcome": "SUCCESS",
        },
    )


def test_store_outgoing_event(event_store, security_event):
    assert event_store.store_outgoing_event(security_event) is True


def test_stored_event_can_be_retrieved(event_store, security_event):
    event_store.store_outgoing_event(security_event)

    pending = event_store.get_pending_events()

    assert len(pending) == 1
    assert pending[0].event_id == security_event.event_id
    assert pending[0].signature == security_event.signature
    assert pending[0].payload == security_event.payload


def test_duplicate_event_storage_is_idempotent(
    event_store,
    security_event,
):
    assert event_store.store_outgoing_event(security_event) is True
    assert event_store.store_outgoing_event(security_event) is True

    assert len(event_store.get_pending_events()) == 1


def test_conflicting_event_id_is_rejected(
    event_store,
    security_event,
):
    event_store.store_outgoing_event(security_event)

    conflicting_event = EventManager(
        "primary",
        TEST_SECRET,
    ).create_event(
        target_formation="secondary",
        layer_id=2,
        event_type="FAILOVER_FAILED",
        severity="CRITICAL",
        component_id="different-firewall",
    )

    conflicting_event.event_id = security_event.event_id

    with pytest.raises(ValueError):
        event_store.store_outgoing_event(conflicting_event)


def test_acknowledged_event_is_not_pending(
    event_store,
    security_event,
):
    event_store.store_outgoing_event(security_event)

    assert event_store.acknowledge_event(
        security_event.event_id
    ) is True

    assert event_store.get_pending_events() == []


def test_acknowledgement_is_idempotent(
    event_store,
    security_event,
):
    event_store.store_outgoing_event(security_event)

    assert event_store.acknowledge_event(
        security_event.event_id
    ) is True

    assert event_store.acknowledge_event(
        security_event.event_id
    ) is True


def test_acknowledgement_of_unknown_event_returns_false(event_store):
    assert event_store.acknowledge_event("unknown-event") is False


def test_database_reopening_preserves_pending_event(
    tmp_path,
    security_event,
):
    database_path = tmp_path / "persistent.db"

    first_store = EventStore(database_path)
    first_store.store_outgoing_event(security_event)

    second_store = EventStore(database_path)

    pending = second_store.get_pending_events()

    assert len(pending) == 1
    assert pending[0].event_id == security_event.event_id


def test_database_reopening_preserves_acknowledgement(
    tmp_path,
    security_event,
):
    database_path = tmp_path / "persistent.db"

    first_store = EventStore(database_path)
    first_store.store_outgoing_event(security_event)
    first_store.acknowledge_event(security_event.event_id)

    second_store = EventStore(database_path)

    assert second_store.get_pending_events() == []


def test_delivery_failure_increments_attempts(
    event_store,
    security_event,
):
    event_store.store_outgoing_event(security_event)

    now = datetime.now(timezone.utc)

    assert event_store.record_delivery_failure(
        security_event.event_id,
        "Receiver unavailable",
        now=now,
    ) is True

    connection = event_store._connect()
    try:
        row = connection.execute(
            "SELECT attempts FROM event_outbox WHERE event_id = ?",
            (security_event.event_id,),
        ).fetchone()
        assert row["attempts"] == 1
    finally:
        connection.close()


def test_failed_event_is_not_retried_before_backoff_expires(
    event_store,
    security_event,
):
    event_store.store_outgoing_event(security_event)

    now = datetime.now(timezone.utc)

    event_store.record_delivery_failure(
        security_event.event_id,
        "Receiver unavailable",
        now=now,
    )

    assert event_store.get_pending_events(
        now=now + timedelta(milliseconds=500)
    ) == []

    assert len(
        event_store.get_pending_events(
            now=now + timedelta(seconds=1)
        )
    ) == 1


def test_retry_delay_increases_exponentially(
    event_store,
    security_event,
):
    event_store.store_outgoing_event(security_event)

    now = datetime.now(timezone.utc)

    expected_delays = [1, 2, 4, 8, 16, 32, 60, 60]

    for expected_delay in expected_delays:
        assert event_store.record_delivery_failure(
            security_event.event_id,
            "Receiver unavailable",
            now=now,
        ) is True

        connection = event_store._connect()
        try:
            row = connection.execute(
                """
                SELECT attempts, next_attempt_at
                FROM event_outbox
                WHERE event_id = ?
                """,
                (security_event.event_id,),
            ).fetchone()

            scheduled = datetime.fromisoformat(
                row["next_attempt_at"]
            )

            assert scheduled == now + timedelta(
                seconds=expected_delay
            )
        finally:
            connection.close()


def test_delivery_failure_is_preserved_after_database_reopening(
    tmp_path,
    security_event,
):
    database_path = tmp_path / "retry_persistence.db"

    first_store = EventStore(database_path)
    first_store.store_outgoing_event(security_event)

    now = datetime.now(timezone.utc)

    first_store.record_delivery_failure(
        security_event.event_id,
        "Receiver unavailable",
        now=now,
    )

    second_store = EventStore(database_path)

    assert second_store.get_pending_events(
        now=now + timedelta(milliseconds=500)
    ) == []

    assert len(
        second_store.get_pending_events(
            now=now + timedelta(seconds=1)
        )
    ) == 1


def test_failure_for_unknown_event_returns_false(event_store):
    assert event_store.record_delivery_failure(
        "unknown-event",
        "Receiver unavailable",
    ) is False


def test_failure_for_delivered_event_returns_false(
    event_store,
    security_event,
):
    event_store.store_outgoing_event(security_event)
    event_store.acknowledge_event(security_event.event_id)

    assert event_store.record_delivery_failure(
        security_event.event_id,
        "Late failure",
    ) is False



def test_store_incoming_event(event_store, security_event):
    receiver = EventManager("secondary", TEST_SECRET)
    fingerprint = receiver._event_fingerprint(security_event)

    assert event_store.store_incoming_event(
        security_event,
        fingerprint,
    ) is True


def test_retrieve_stored_incoming_event(event_store, security_event):
    receiver = EventManager("secondary", TEST_SECRET)
    fingerprint = receiver._event_fingerprint(security_event)

    event_store.store_incoming_event(
        security_event,
        fingerprint,
    )

    result = event_store.get_received_event(
        security_event.event_id
    )

    assert result is not None

    stored_event, stored_fingerprint = result

    assert stored_event.event_id == security_event.event_id
    assert stored_event.signature == security_event.signature
    assert stored_fingerprint == fingerprint


def test_duplicate_incoming_event_is_idempotent(
    event_store,
    security_event,
):
    receiver = EventManager("secondary", TEST_SECRET)
    fingerprint = receiver._event_fingerprint(security_event)

    assert event_store.store_incoming_event(
        security_event,
        fingerprint,
    ) is True

    assert event_store.store_incoming_event(
        security_event,
        fingerprint,
    ) is True


def test_conflicting_incoming_event_id_is_rejected(
    event_store,
    security_event,
):
    receiver = EventManager("secondary", TEST_SECRET)
    fingerprint = receiver._event_fingerprint(security_event)

    event_store.store_incoming_event(
        security_event,
        fingerprint,
    )

    conflicting_event = EventManager(
        "primary",
        TEST_SECRET,
    ).create_event(
        target_formation="secondary",
        layer_id=2,
        event_type="FAILOVER_FAILED",
        severity="CRITICAL",
        component_id="different-firewall",
    )

    conflicting_event.event_id = security_event.event_id
    conflicting_fingerprint = receiver._event_fingerprint(
        conflicting_event
    )

    with pytest.raises(ValueError):
        event_store.store_incoming_event(
            conflicting_event,
            conflicting_fingerprint,
        )


def test_incoming_event_survives_database_reopening(
    tmp_path,
    security_event,
):
    database_path = tmp_path / "inbox_persistence.db"

    receiver = EventManager("secondary", TEST_SECRET)
    fingerprint = receiver._event_fingerprint(security_event)

    first_store = EventStore(database_path)

    first_store.store_incoming_event(
        security_event,
        fingerprint,
    )

    second_store = EventStore(database_path)

    result = second_store.get_received_event(
        security_event.event_id
    )

    assert result is not None
    assert result[0].event_id == security_event.event_id
    assert result[1] == fingerprint


def test_unknown_incoming_event_returns_none(event_store):
    assert event_store.get_received_event("unknown-event") is None


def test_empty_incoming_fingerprint_is_rejected(
    event_store,
    security_event,
):
    with pytest.raises(ValueError):
        event_store.store_incoming_event(
            security_event,
            "",
        )


def test_empty_incoming_event_id_lookup_is_rejected(event_store):
    with pytest.raises(ValueError):
        event_store.get_received_event("")
