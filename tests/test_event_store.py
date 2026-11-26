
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


# ---------------------------------------------------------
# Step 14: Recovery Journal Tests
# ---------------------------------------------------------


def test_create_recovery_record_persists_prepared_state(
    event_store,
):
    result = event_store.create_recovery_record(
        recovery_id="recovery-001",
        active_component_id="primary-firewall-01",
        standby_component_id="primary-firewall-02",
        formation="primary",
        layer_id=1,
        previous_status="healthy",
        reason="Active component failed health verification",
    )

    assert result is True

    connection = event_store._connect()

    try:
        row = connection.execute(
            """
            SELECT recovery_id,
                   active_component_id,
                   standby_component_id,
                   formation,
                   layer_id,
                   previous_status,
                   state,
                   reason,
                   created_at,
                   updated_at
            FROM recovery_journal
            WHERE recovery_id = ?
            """,
            ("recovery-001",),
        ).fetchone()

    finally:
        connection.close()

    assert row is not None
    assert row["recovery_id"] == "recovery-001"
    assert row["active_component_id"] == "primary-firewall-01"
    assert row["standby_component_id"] == "primary-firewall-02"
    assert row["formation"] == "primary"
    assert row["layer_id"] == 1
    assert row["previous_status"] == "healthy"
    assert row["state"] == "PREPARED"
    assert row["reason"] == (
        "Active component failed health verification"
    )
    assert row["created_at"]
    assert row["updated_at"] == row["created_at"]


def test_recovery_record_survives_database_reopening(tmp_path):
    database_path = tmp_path / "recovery_persistence.db"

    first_store = EventStore(database_path)

    first_store.create_recovery_record(
        recovery_id="recovery-persistent-001",
        active_component_id="primary-firewall-01",
        standby_component_id="primary-firewall-02",
        formation="primary",
        layer_id=1,
        previous_status="healthy",
        reason="Testing recovery persistence",
    )

    second_store = EventStore(database_path)

    connection = second_store._connect()

    try:
        row = connection.execute(
            """
            SELECT recovery_id, state
            FROM recovery_journal
            WHERE recovery_id = ?
            """,
            ("recovery-persistent-001",),
        ).fetchone()

    finally:
        connection.close()

    assert row is not None
    assert row["recovery_id"] == "recovery-persistent-001"
    assert row["state"] == "PREPARED"


def test_create_recovery_record_rejects_duplicate_id(event_store):
    arguments = {
        "recovery_id": "recovery-duplicate",
        "active_component_id": "firewall-01",
        "standby_component_id": "firewall-02",
        "formation": "primary",
        "layer_id": 1,
        "previous_status": "healthy",
        "reason": "Test recovery",
    }

    assert event_store.create_recovery_record(**arguments) is True

    with pytest.raises(
        ValueError,
        match="Recovery record already exists",
    ):
        event_store.create_recovery_record(**arguments)


@pytest.mark.parametrize(
    "overrides",
    [
        {"recovery_id": ""},
        {"active_component_id": ""},
        {"standby_component_id": ""},
        {
            "active_component_id": "same",
            "standby_component_id": "same",
        },
        {"formation": "invalid"},
        {"layer_id": 0},
        {"layer_id": 9},
        {"layer_id": True},
        {"previous_status": "unknown"},
        {"reason": ""},
        {"recovery_id": " recovery-padded"},
        {"active_component_id": " firewall-01"},
        {"standby_component_id": "firewall-02 "},
        {"formation": []},
        {"previous_status": []},
        {"reason": None},
    ],
)
def test_create_recovery_record_rejects_invalid_input(
    event_store,
    overrides,
):
    arguments = {
        "recovery_id": "recovery-invalid",
        "active_component_id": "firewall-01",
        "standby_component_id": "firewall-02",
        "formation": "primary",
        "layer_id": 1,
        "previous_status": "healthy",
        "reason": "Test recovery",
    }

    arguments.update(overrides)

    with pytest.raises(ValueError):
        event_store.create_recovery_record(**arguments)


def test_get_recovery_record_returns_existing_record(event_store):
    event_store.create_recovery_record(
        recovery_id="recovery-read-001",
        active_component_id="firewall-01",
        standby_component_id="firewall-02",
        formation="primary",
        layer_id=1,
        previous_status="healthy",
        reason="Testing recovery retrieval",
    )

    record = event_store.get_recovery_record("recovery-read-001")

    assert record is not None
    assert record["recovery_id"] == "recovery-read-001"
    assert record["state"] == "PREPARED"
    assert record["active_component_id"] == "firewall-01"
    assert record["standby_component_id"] == "firewall-02"


def test_get_recovery_record_returns_none_for_unknown_id(event_store):
    assert event_store.get_recovery_record("unknown-recovery") is None


def test_get_recovery_record_rejects_empty_id(event_store):
    with pytest.raises(ValueError):
        event_store.get_recovery_record("")


def test_get_recovery_records_returns_all_records(event_store):
    for recovery_id in ("recovery-001", "recovery-002"):
        event_store.create_recovery_record(
            recovery_id=recovery_id,
            active_component_id=f"{recovery_id}-active",
            standby_component_id=f"{recovery_id}-standby",
            formation="primary",
            layer_id=1,
            previous_status="healthy",
            reason="Testing recovery listing",
        )

    records = event_store.get_recovery_records()

    assert len(records) == 2
    assert {record["recovery_id"] for record in records} == {
        "recovery-001",
        "recovery-002",
    }


def test_get_recovery_records_filters_prepared_state(event_store):
    event_store.create_recovery_record(
        recovery_id="recovery-prepared",
        active_component_id="firewall-01",
        standby_component_id="firewall-02",
        formation="primary",
        layer_id=1,
        previous_status="healthy",
        reason="Prepared recovery",
    )

    records = event_store.get_recovery_records(state="PREPARED")

    assert len(records) == 1
    assert records[0]["recovery_id"] == "recovery-prepared"


def test_get_recovery_records_returns_empty_for_unused_state(event_store):
    assert event_store.get_recovery_records(state="COMPLETED") == []


def test_get_recovery_records_rejects_invalid_state(event_store):
    with pytest.raises(ValueError):
        event_store.get_recovery_records(state="INVALID")


def test_update_recovery_state_completes_prepared_record(event_store):
    event_store.create_recovery_record(
        recovery_id="recovery-complete-001",
        active_component_id="firewall-01",
        standby_component_id="firewall-02",
        formation="primary",
        layer_id=1,
        previous_status="unavailable",
        reason="Testing successful recovery",
    )

    result = event_store.update_recovery_state(
        "recovery-complete-001",
        "COMPLETED",
    )

    record = event_store.get_recovery_record("recovery-complete-001")

    assert result is True
    assert record["state"] == "COMPLETED"
    assert record["updated_at"]


@pytest.mark.parametrize(
    "new_state",
    [
        "COMPLETED",
        "ABORTED",
        "REQUIRES_RECONCILIATION",
    ],
)
def test_update_recovery_state_allows_valid_transitions(
    event_store,
    new_state,
):
    event_store.create_recovery_record(
        recovery_id=f"recovery-transition-{new_state}",
        active_component_id="firewall-01",
        standby_component_id="firewall-02",
        formation="primary",
        layer_id=1,
        previous_status="healthy",
        reason="Testing valid transitions",
    )

    result = event_store.update_recovery_state(
        f"recovery-transition-{new_state}",
        new_state,
    )

    assert result is True
    assert (
        event_store.get_recovery_record(
            f"recovery-transition-{new_state}"
        )["state"]
        == new_state
    )


def test_update_recovery_state_is_idempotent(event_store):
    event_store.create_recovery_record(
        recovery_id="recovery-idempotent",
        active_component_id="firewall-01",
        standby_component_id="firewall-02",
        formation="primary",
        layer_id=1,
        previous_status="healthy",
        reason="Testing idempotency",
    )

    assert event_store.update_recovery_state(
        "recovery-idempotent",
        "COMPLETED",
    ) is True

    completed_record = event_store.get_recovery_record(
        "recovery-idempotent"
    )

    assert event_store.update_recovery_state(
        "recovery-idempotent",
        "COMPLETED",
    ) is True

    repeated_record = event_store.get_recovery_record(
        "recovery-idempotent"
    )

    assert repeated_record["state"] == "COMPLETED"
    assert repeated_record["updated_at"] == completed_record["updated_at"]


@pytest.mark.parametrize(
    ("initial_state", "requested_state"),
    [
        ("COMPLETED", "ABORTED"),
        ("ABORTED", "COMPLETED"),
        ("REQUIRES_RECONCILIATION", "COMPLETED"),
        ("REQUIRES_RECONCILIATION", "ABORTED"),
    ],
)
def test_update_recovery_state_rejects_terminal_transitions(
    event_store,
    initial_state,
    requested_state,
):
    recovery_id = f"recovery-terminal-{initial_state}"

    event_store.create_recovery_record(
        recovery_id=recovery_id,
        active_component_id="firewall-01",
        standby_component_id="firewall-02",
        formation="primary",
        layer_id=1,
        previous_status="healthy",
        reason="Testing terminal-state protection",
    )

    event_store.update_recovery_state(recovery_id, initial_state)

    with pytest.raises(ValueError):
        event_store.update_recovery_state(
            recovery_id,
            requested_state,
        )

    record = event_store.get_recovery_record(recovery_id)
    assert record["state"] == initial_state


def test_update_recovery_state_returns_false_for_unknown_id(event_store):
    assert event_store.update_recovery_state(
        "unknown-recovery",
        "COMPLETED",
    ) is False


@pytest.mark.parametrize(
    "recovery_id",
    [
        "",
        None,
        123,
    ],
)
def test_update_recovery_state_rejects_invalid_recovery_id(
    event_store,
    recovery_id,
):
    with pytest.raises(ValueError):
        event_store.update_recovery_state(recovery_id, "COMPLETED")


@pytest.mark.parametrize(
    "new_state",
    [
        "",
        None,
        "INVALID",
        "prepared",
    ],
)
def test_update_recovery_state_rejects_invalid_state(
    event_store,
    new_state,
):
    with pytest.raises(ValueError):
        event_store.update_recovery_state(
            "recovery-invalid-state",
            new_state,
        )


def test_prepared_recovery_is_detected_after_database_reopening(tmp_path):
    database_path = tmp_path / "recovery_restart.db"

    first_store = EventStore(database_path)

    first_store.create_recovery_record(
        recovery_id="recovery-interrupted-001",
        active_component_id="primary-firewall-01",
        standby_component_id="primary-firewall-02",
        formation="primary",
        layer_id=1,
        previous_status="unavailable",
        reason="Simulated interrupted recovery",
    )

    second_store = EventStore(database_path)

    unresolved = second_store.get_recovery_records(
        state="PREPARED"
    )

    assert len(unresolved) == 1
    assert unresolved[0]["recovery_id"] == (
        "recovery-interrupted-001"
    )
    assert unresolved[0]["state"] == "PREPARED"
    assert unresolved[0]["active_component_id"] == (
        "primary-firewall-01"
    )
    assert unresolved[0]["standby_component_id"] == (
        "primary-firewall-02"
    )

@pytest.mark.parametrize(
    "recovery_id",
    [
        " recovery-leading",
        "recovery-trailing ",
        "   ",
    ],
)
def test_get_recovery_record_rejects_surrounding_whitespace(
    event_store,
    recovery_id,
):
    with pytest.raises(ValueError):
        event_store.get_recovery_record(recovery_id)


@pytest.mark.parametrize(
    "recovery_id",
    [
        " recovery-leading",
        "recovery-trailing ",
        "   ",
    ],
)
def test_update_recovery_state_rejects_surrounding_whitespace(
    event_store,
    recovery_id,
):
    with pytest.raises(ValueError):
        event_store.update_recovery_state(
            recovery_id,
            "COMPLETED",
        )
