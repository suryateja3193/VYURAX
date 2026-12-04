import sqlite3
import pytest
from datetime import datetime, timedelta, timezone

from backend.app.core.event_manager import EventManager
from backend.app.core.event_store import EventStore

from backend.app.core.component_manager import (
    ComponentRole,
    ComponentStatus,
    Formation,
    SecurityComponent,
)

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier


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


def test_get_outbox_status_counts_pending_and_delivered_events(
    event_store,
    security_event,
):
    second_event = EventManager(
        "primary",
        TEST_SECRET,
    ).create_event(
        target_formation="secondary",
        layer_id=2,
        event_type="FAILOVER_SUCCESS",
        severity="HIGH",
        component_id="primary-firewall-02",
    )

    third_event = EventManager(
        "primary",
        TEST_SECRET,
    ).create_event(
        target_formation="secondary",
        layer_id=3,
        event_type="FAILOVER_SUCCESS",
        severity="HIGH",
        component_id="primary-firewall-03",
    )

    event_store.store_outgoing_event(security_event)
    event_store.store_outgoing_event(second_event)
    event_store.store_outgoing_event(third_event)

    event_store.acknowledge_event(security_event.event_id)

    assert event_store.get_outbox_status() == {
        "pending": 2,
        "delivered": 1,
    }


def test_get_outbox_status_counts_pending_events_waiting_for_retry(
    event_store,
    security_event,
):
    event_store.store_outgoing_event(security_event)

    now = datetime.now(timezone.utc)

    assert event_store.record_delivery_failure(
        security_event.event_id,
        "Temporary delivery failure",
        now=now,
    ) is True

    # The event is pending but not yet eligible for delivery.
    assert event_store.get_pending_events(
        now=now + timedelta(milliseconds=500)
    ) == []

    # Lifecycle status must still count it as pending.
    assert event_store.get_outbox_status() == {
        "pending": 1,
        "delivered": 0,
    }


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



def _prepare_validated_recovery(event_store, recovery_id):
    active = SecurityComponent(
        component_id="firewall-01",
        formation=Formation.PRIMARY,
        layer_id=1,
        function="firewall",
        role=ComponentRole.ACTIVE,
        status=ComponentStatus.UNAVAILABLE,
        config_verified=True,
    )
    standby = SecurityComponent(
        component_id="firewall-02",
        formation=Formation.PRIMARY,
        layer_id=1,
        function="firewall",
        role=ComponentRole.STANDBY,
        status=ComponentStatus.HEALTHY,
        standby_for="firewall-01",
        config_verified=True,
    )
    assert event_store.store_components([active, standby]) is True
    assert event_store.create_recovery_record(
        recovery_id=recovery_id,
        active_component_id=active.component_id,
        standby_component_id=standby.component_id,
        formation="primary",
        layer_id=1,
        previous_status="unavailable",
        reason="Validated recovery transition test",
        expected_snapshots=(active, standby),
    ) is True
    return active, standby


def _finish_validated_recovery(event_store, recovery_id, pair, state):
    from dataclasses import replace

    active, standby = pair
    before = event_store.get_components()
    journal = event_store.get_recovery_record(recovery_id)

    with pytest.raises(ValueError, match="Invalid recovery transition"):
        event_store.update_recovery_state(recovery_id, state)

    assert event_store.get_components() == before
    assert event_store.get_recovery_record(recovery_id) == journal

    old, new = replace(active), replace(standby)
    if state == "COMPLETED":
        old.role = ComponentRole.STANDBY
        old.standby_for = new.component_id
        new.role = ComponentRole.ACTIVE
        new.standby_for = None

    assert event_store.persist_component_transition(
        recovery_id, (old, new), state,
        expected_snapshots=pair,
    ) is True

    rows = {
        row["component_id"]: row
        for row in event_store.get_components()
    }
    for component in (old, new):
        row = rows[component.component_id]
        assert row["role"] == component.role.value
        assert row["standby_for"] == component.standby_for
        assert row["status"] == component.status.value
        assert row["config_verified"] is component.config_verified
        assert row["component_generation"] == component.component_generation
        assert component.component_generation == int(state == "COMPLETED")

    assert event_store.get_recovery_record(recovery_id)["state"] == state
    return old, new


def test_update_recovery_state_completes_prepared_record(event_store):
    recovery_id = "recovery-complete-001"
    pair = _prepare_validated_recovery(event_store, recovery_id)
    _finish_validated_recovery(event_store, recovery_id, pair, "COMPLETED")
    record = event_store.get_recovery_record(recovery_id)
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
    recovery_id = f"recovery-transition-{new_state}"
    pair = _prepare_validated_recovery(event_store, recovery_id)
    if new_state == "REQUIRES_RECONCILIATION":
        before = event_store.get_components()
        assert event_store.update_recovery_state(recovery_id, new_state) is True
        assert event_store.get_components() == before
    else:
        _finish_validated_recovery(event_store, recovery_id, pair, new_state)
    assert event_store.get_recovery_record(recovery_id)["state"] == new_state


def test_update_recovery_state_is_idempotent(event_store):
    recovery_id = "recovery-idempotent"
    pair = _prepare_validated_recovery(event_store, recovery_id)
    _finish_validated_recovery(event_store, recovery_id, pair, "COMPLETED")
    completed_record = event_store.get_recovery_record(recovery_id)
    components = event_store.get_components()
    assert event_store.update_recovery_state(recovery_id, "COMPLETED") is True
    repeated_record = event_store.get_recovery_record(recovery_id)
    assert repeated_record == completed_record
    assert event_store.get_components() == components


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
    pair = _prepare_validated_recovery(event_store, recovery_id)
    if initial_state == "REQUIRES_RECONCILIATION":
        assert event_store.update_recovery_state(recovery_id, initial_state) is True
    else:
        _finish_validated_recovery(event_store, recovery_id, pair, initial_state)
    before = event_store.get_components()
    journal = event_store.get_recovery_record(recovery_id)
    with pytest.raises(ValueError):
        event_store.update_recovery_state(recovery_id, requested_state)
    assert event_store.get_recovery_record(recovery_id) == journal
    assert journal["state"] == initial_state
    assert event_store.get_components() == before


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


def create_test_component():
    return SecurityComponent(
        component_id="primary-firewall",
        layer_id=1,
        formation=Formation.PRIMARY,
        function="firewall",
        role=ComponentRole.ACTIVE,
        status=ComponentStatus.HEALTHY,
        standby_for=None,
        config_verified=True,
    )


def test_store_component(event_store):
    component = create_test_component()

    assert event_store.store_component(component) is True

    records = event_store.get_components()

    assert len(records) == 1
    assert records[0]["component_id"] == "primary-firewall"
    assert records[0]["layer_id"] == 1
    assert records[0]["formation"] == "primary"
    assert records[0]["function"] == "firewall"
    assert records[0]["role"] == "active"
    assert records[0]["status"] == "healthy"
    assert records[0]["standby_for"] is None
    assert records[0]["config_verified"] is True


def test_store_components_persists_batch_atomically(event_store):
    active = create_test_component()
    standby = create_test_standby_component()

    assert event_store.store_components(
        [active, standby],
        allow_update=False,
    ) is True

    records = {
        record["component_id"]: record
        for record in event_store.get_components()
    }

    assert len(records) == 2
    assert records["primary-firewall"]["role"] == "active"
    assert records["primary-firewall-standby"]["role"] == "standby"
    assert records["primary-firewall-standby"]["standby_for"] == (
        "primary-firewall"
    )


def test_store_components_rejects_duplicate_ids_in_batch(event_store):
    active = create_test_component()
    duplicate = create_test_standby_component()
    duplicate.component_id = active.component_id

    with pytest.raises(ValueError, match="Duplicate component ID"):
        event_store.store_components([active, duplicate])

    assert event_store.get_components() == []



def test_store_components_rolls_back_on_database_write_failure(
    event_store,
    monkeypatch,
):
    import sqlite3

    active = create_test_component()
    standby = create_test_standby_component()

    original_connect = event_store._connect
    write_count = 0

    class FailingConnection:
        def __init__(self, connection):
            self.connection = connection

        @property
        def in_transaction(self):
            return self.connection.in_transaction

        def execute(self, sql, parameters=()):
            nonlocal write_count

            if sql.lstrip().upper().startswith(
                "INSERT INTO SECURITY_COMPONENTS"
            ):
                write_count += 1

                if write_count == 2:
                    assert self.connection.in_transaction

                    # Confirm the first insertion really occurred
                    # before injecting the second-write failure.
                    count = self.connection.execute(
                        "SELECT COUNT(*) FROM security_components"
                    ).fetchone()[0]

                    assert count == 1

                    raise sqlite3.OperationalError(
                        "Simulated failure after first batch insert."
                    )

            return self.connection.execute(sql, parameters)

        def commit(self):
            return self.connection.commit()

        def rollback(self):
            return self.connection.rollback()

        def close(self):
            return self.connection.close()

    monkeypatch.setattr(
        event_store,
        "_connect",
        lambda: FailingConnection(original_connect()),
    )

    with pytest.raises(
        sqlite3.OperationalError,
        match="Simulated failure after first batch insert",
    ):
        event_store.store_components([active, standby])

    assert write_count == 2
    assert event_store.get_components() == []
    assert active.component_generation == 0
    assert standby.component_generation == 0
    assert active.config_verified is True
    assert standby.config_verified is True



def test_component_persists_after_database_reopen(tmp_path):
    database_path = tmp_path / "component_restart.db"

    first_store = EventStore(database_path)
    component = create_test_component()

    first_store.store_component(component)

    second_store = EventStore(database_path)
    records = second_store.get_components()

    assert len(records) == 1
    assert records[0]["component_id"] == "primary-firewall"
    assert records[0]["status"] == "healthy"


def test_store_component_updates_existing_record(event_store):
    component = create_test_component()

    event_store.store_component(component)

    component.status = ComponentStatus.DEGRADED

    assert event_store.store_component(component) is True

    records = event_store.get_components()

    assert len(records) == 1
    assert records[0]["status"] == "degraded"


def test_get_component_by_id(event_store):
    component = create_test_component()
    event_store.store_component(component)

    records = event_store.get_components("primary-firewall")

    assert len(records) == 1
    assert records[0]["component_id"] == "primary-firewall"


def test_get_unknown_component_returns_empty_list(event_store):
    assert event_store.get_components("unknown-component") == []


def create_test_standby_component():
    return SecurityComponent(
        component_id="primary-firewall-standby",
        layer_id=1,
        formation=Formation.PRIMARY,
        function="firewall",
        role=ComponentRole.STANDBY,
        status=ComponentStatus.HEALTHY,
        standby_for="primary-firewall",
        config_verified=True,
    )


def create_test_recovery_record(event_store):
    return event_store.create_recovery_record(
        recovery_id="recovery-component-001",
        active_component_id="primary-firewall",
        standby_component_id="primary-firewall-standby",
        formation="primary",
        layer_id=1,
        previous_status="unavailable",
        reason="Component transition test",
    )


def create_persisted_test_recovery_record(event_store):
    active = create_test_component()
    active.status = ComponentStatus.UNAVAILABLE

    standby = create_test_standby_component()

    assert event_store.store_components(
        [active, standby],
        allow_update=False,
    ) is True

    assert create_test_recovery_record(event_store) is True



def test_persist_component_transition_completed(event_store):
    create_persisted_test_recovery_record(event_store)

    old_active = create_test_component()
    old_active.role = ComponentRole.STANDBY
    old_active.status = ComponentStatus.UNAVAILABLE
    old_active.standby_for = "primary-firewall-standby"

    new_active = create_test_standby_component()
    new_active.role = ComponentRole.ACTIVE
    new_active.standby_for = None

    assert event_store.persist_component_transition(
        "recovery-component-001",
        (old_active, new_active),
        "COMPLETED",
    ) is True

    journal = event_store.get_recovery_record(
        "recovery-component-001"
    )

    assert journal["state"] == "COMPLETED"

    records = {
        record["component_id"]: record
        for record in event_store.get_components()
    }

    assert records["primary-firewall"]["role"] == "standby"
    assert records["primary-firewall"]["standby_for"] == (
        "primary-firewall-standby"
    )

    assert records["primary-firewall-standby"]["role"] == "active"
    assert records["primary-firewall-standby"]["standby_for"] is None

    assert records["primary-firewall"]["component_generation"] == 1
    assert records["primary-firewall-standby"]["component_generation"] == 1

    assert old_active.component_generation == 1
    assert new_active.component_generation == 1

    assert records["primary-firewall"]["config_verified"] is True
    assert records["primary-firewall-standby"]["config_verified"] is True


def test_persist_component_transition_aborted(event_store):
    create_persisted_test_recovery_record(event_store)
    before = event_store.get_components()

    old_active = create_test_component()
    old_active.status = ComponentStatus.UNAVAILABLE

    standby = create_test_standby_component()

    assert event_store.persist_component_transition(
        "recovery-component-001",
        (old_active, standby),
        "ABORTED",
    ) is True

    journal = event_store.get_recovery_record(
        "recovery-component-001"
    )

    assert journal["state"] == "ABORTED"

    records = {
        record["component_id"]: record
        for record in event_store.get_components()
    }

    assert records["primary-firewall"]["role"] == "active"
    assert records["primary-firewall-standby"]["role"] == "standby"

    assert event_store.get_components() == before

    assert old_active.component_generation == 0
    assert standby.component_generation == 0

    assert records["primary-firewall"]["component_generation"] == 0
    assert records["primary-firewall-standby"]["component_generation"] == 0


def test_persist_component_transition_rejects_wrong_component_ids(
    event_store,
):
    create_test_recovery_record(event_store)

    first = create_test_component()
    second = create_test_standby_component()
    second.component_id = "unrelated-component"

    with pytest.raises(ValueError):
        event_store.persist_component_transition(
            "recovery-component-001",
            (first, second),
            "COMPLETED",
        )

    assert event_store.get_components() == []

    journal = event_store.get_recovery_record(
        "recovery-component-001"
    )

    assert journal["state"] == "PREPARED"


def test_persist_component_transition_rolls_back_on_invalid_component(
    event_store,
):
    create_test_recovery_record(event_store)

    first = create_test_component()

    second = create_test_standby_component()
    second.standby_for = None

    with pytest.raises(ValueError):
        event_store.persist_component_transition(
            "recovery-component-001",
            (first, second),
            "COMPLETED",
        )

    assert event_store.get_components() == []

    journal = event_store.get_recovery_record(
        "recovery-component-001"
    )

    assert journal["state"] == "PREPARED"


def test_persist_component_transition_rolls_back_on_database_write_failure(
    event_store,
    monkeypatch,
):
    import sqlite3

    create_persisted_test_recovery_record(event_store)
    before = event_store.get_components()
    journal_before = event_store.get_recovery_record(
        "recovery-component-001"
    )

    old_active = create_test_component()
    old_active.role = ComponentRole.STANDBY
    old_active.status = ComponentStatus.UNAVAILABLE
    old_active.standby_for = "primary-firewall-standby"

    new_active = create_test_standby_component()
    new_active.role = ComponentRole.ACTIVE
    new_active.standby_for = None

    original_connect = event_store._connect
    write_count = 0

    class FailingConnection:
        def __init__(self, connection):
            self.connection = connection

        @property
        def in_transaction(self):
            return self.connection.in_transaction

        def execute(self, sql, parameters=()):
            nonlocal write_count

            if sql.lstrip().upper().startswith(
                "UPDATE SECURITY_COMPONENTS"
            ):
                write_count += 1

                if write_count == 2:
                    assert self.connection.in_transaction

                    first_write = self.connection.execute(
                        """
                        SELECT role, component_generation
                        FROM security_components
                        WHERE component_id = ?
                        """,
                        ("primary-firewall",),
                    ).fetchone()

                    assert first_write["role"] == "standby"
                    assert first_write["component_generation"] == 1

                    raise sqlite3.OperationalError(
                        "Simulated second component write failure."
                    )

            return self.connection.execute(sql, parameters)

        def commit(self):
            return self.connection.commit()

        def rollback(self):
            return self.connection.rollback()

        def close(self):
            return self.connection.close()

    monkeypatch.setattr(
        event_store,
        "_connect",
        lambda: FailingConnection(original_connect()),
    )

    with pytest.raises(
        sqlite3.OperationalError,
        match="Simulated second component write failure",
    ):
        event_store.persist_component_transition(
            "recovery-component-001",
            (old_active, new_active),
            "COMPLETED",
        )

    assert write_count == 2

    assert event_store.get_components() == before

    journal = event_store.get_recovery_record(
        "recovery-component-001"
    )

    assert journal["state"] == "PREPARED"

    assert journal == journal_before

    assert old_active.component_generation == 0
    assert new_active.component_generation == 0

    assert old_active.config_verified is True
    assert new_active.config_verified is True


def test_persist_component_transition_rejects_wrong_layer(
    event_store,
):
    create_test_recovery_record(event_store)

    first = create_test_component()
    second = create_test_standby_component()
    second.layer_id = 2

    with pytest.raises(ValueError):
        event_store.persist_component_transition(
            "recovery-component-001",
            (first, second),
            "COMPLETED",
        )

    assert event_store.get_components() == []

    journal = event_store.get_recovery_record(
        "recovery-component-001"
    )

    assert journal["state"] == "PREPARED"


def test_persist_component_transition_unknown_recovery(
    event_store,
):
    first = create_test_component()
    second = create_test_standby_component()

    assert event_store.persist_component_transition(
        "unknown-recovery",
        (first, second),
        "COMPLETED",
    ) is False

    assert event_store.get_components() == []

@pytest.mark.parametrize(
    ("standby_status", "config_verified"),
    [
        (ComponentStatus.DEGRADED, True),
        (ComponentStatus.HEALTHY, False),
    ],
)
def test_persist_component_transition_rejects_untrusted_standby(
    event_store,
    standby_status,
    config_verified,
):
    create_test_recovery_record(event_store)

    old_active = create_test_component()
    old_active.role = ComponentRole.STANDBY
    old_active.status = ComponentStatus.UNAVAILABLE
    old_active.standby_for = "primary-firewall-standby"

    new_active = create_test_standby_component()
    new_active.role = ComponentRole.ACTIVE
    new_active.standby_for = None
    new_active.status = standby_status
    new_active.config_verified = config_verified

    with pytest.raises(ValueError):
        event_store.persist_component_transition(
            "recovery-component-001",
            (old_active, new_active),
            "COMPLETED",
        )

    journal = event_store.get_recovery_record(
        "recovery-component-001"
    )

    assert journal["state"] == "PREPARED"
    assert event_store.get_components() == []

@pytest.mark.parametrize(
    ("second_active", "second_standby"),
    [
        ("firewall-01", "firewall-03"),
        ("firewall-03", "firewall-02"),
        ("firewall-02", "firewall-03"),
        ("firewall-03", "firewall-01"),
    ],
)
def test_create_recovery_record_rejects_overlapping_unresolved_ownership(
    event_store,
    second_active,
    second_standby,
):
    event_store.create_recovery_record(
        recovery_id="recovery-ownership-001",
        active_component_id="firewall-01",
        standby_component_id="firewall-02",
        formation="primary",
        layer_id=1,
        previous_status="healthy",
        reason="First recovery operation",
    )

    with pytest.raises(ValueError):
        event_store.create_recovery_record(
            recovery_id="recovery-ownership-002",
            active_component_id=second_active,
            standby_component_id=second_standby,
            formation="primary",
            layer_id=1,
            previous_status="healthy",
            reason="Overlapping recovery operation",
        )

    records = event_store.get_recovery_records()

    assert len(records) == 1
    assert records[0]["recovery_id"] == "recovery-ownership-001"
    assert records[0]["state"] == "PREPARED"


@pytest.mark.parametrize(
    "terminal_state",
    [
        "COMPLETED",
        "ABORTED",
    ],
)
def test_terminal_recovery_releases_component_ownership(
    event_store,
    terminal_state,
):
    recovery_id = "recovery-release-001"
    pair = _prepare_validated_recovery(event_store, recovery_id)
    old, new = _finish_validated_recovery(
        event_store, recovery_id, pair, terminal_state
    )

    if terminal_state == "COMPLETED":
        active, standby = new, old
        active.status = ComponentStatus.UNAVAILABLE
        standby.status = ComponentStatus.HEALTHY
        assert event_store.store_components(
            [active, standby], allow_update=True
        ) is True
    else:
        active, standby = old, new

    assert event_store.create_recovery_record(
        recovery_id="recovery-release-002",
        active_component_id=active.component_id,
        standby_component_id=standby.component_id,
        formation="primary",
        layer_id=1,
        previous_status="unavailable",
        reason="Validated ownership reuse",
        expected_snapshots=(active, standby),
    ) is True
    assert event_store.get_recovery_record(recovery_id)["state"] == terminal_state
    assert event_store.get_recovery_record("recovery-release-002")["state"] == "PREPARED"


def test_reconciliation_required_recovery_retains_component_ownership(
    event_store,
):
    event_store.create_recovery_record(
        recovery_id="recovery-reconcile-001",
        active_component_id="firewall-01",
        standby_component_id="firewall-02",
        formation="primary",
        layer_id=1,
        previous_status="healthy",
        reason="Testing reconciliation ownership",
    )

    assert event_store.update_recovery_state(
        "recovery-reconcile-001",
        "REQUIRES_RECONCILIATION",
    ) is True

    with pytest.raises(ValueError):
        event_store.create_recovery_record(
            recovery_id="recovery-reconcile-002",
            active_component_id="firewall-03",
            standby_component_id="firewall-01",
            formation="primary",
            layer_id=1,
            previous_status="healthy",
            reason="Testing blocked ownership reuse",
        )

    record = event_store.get_recovery_record(
        "recovery-reconcile-001"
    )

    assert record["state"] == "REQUIRES_RECONCILIATION"

def test_primary_and_secondary_recovery_ownership_is_independent(
    event_store,
):
    assert event_store.create_recovery_record(
        recovery_id="recovery-primary-001",
        active_component_id="primary-firewall-01",
        standby_component_id="primary-firewall-02",
        formation="primary",
        layer_id=1,
        previous_status="healthy",
        reason="Testing primary recovery isolation",
    ) is True

    assert event_store.create_recovery_record(
        recovery_id="recovery-secondary-001",
        active_component_id="secondary-firewall-01",
        standby_component_id="secondary-firewall-02",
        formation="secondary",
        layer_id=1,
        previous_status="healthy",
        reason="Testing secondary recovery isolation",
    ) is True

    records = event_store.get_recovery_records()

    assert len(records) == 2
    assert {record["formation"] for record in records} == {
        "primary",
        "secondary",
    }

def test_recovery_ownership_update_rejects_component_collision(
    event_store,
):
    event_store.create_recovery_record(
        recovery_id="recovery-update-001",
        active_component_id="firewall-01",
        standby_component_id="firewall-02",
        formation="primary",
        layer_id=1,
        previous_status="healthy",
        reason="First recovery operation",
    )

    event_store.create_recovery_record(
        recovery_id="recovery-update-002",
        active_component_id="firewall-03",
        standby_component_id="firewall-04",
        formation="primary",
        layer_id=1,
        previous_status="healthy",
        reason="Second recovery operation",
    )

    connection = event_store._connect()

    try:
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                """
                UPDATE recovery_journal
                SET standby_component_id = ?
                WHERE recovery_id = ?
                """,
                ("firewall-01", "recovery-update-002"),
            )
    finally:
        connection.close()

    first = event_store.get_recovery_record(
        "recovery-update-001"
    )
    second = event_store.get_recovery_record(
        "recovery-update-002"
    )

    assert first["standby_component_id"] == "firewall-02"
    assert second["standby_component_id"] == "firewall-04"

def test_concurrent_recovery_creation_prevents_duplicate_ownership(
    tmp_path,
):
    database_path = tmp_path / "concurrent_recovery.db"

    first_store = EventStore(database_path)
    second_store = EventStore(database_path)

    barrier = Barrier(2)

    def create_recovery(store, recovery_id):
        barrier.wait()

        try:
            store.create_recovery_record(
                recovery_id=recovery_id,
                active_component_id="firewall-01",
                standby_component_id="firewall-02",
                formation="primary",
                layer_id=1,
                previous_status="healthy",
                reason="Concurrent recovery ownership test",
            )
            return "CREATED"
        except ValueError:
            return "REJECTED"

    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(
            create_recovery,
            first_store,
            "recovery-concurrent-001",
        )
        second = executor.submit(
            create_recovery,
            second_store,
            "recovery-concurrent-002",
        )

        results = [first.result(), second.result()]

    assert results.count("CREATED") == 1
    assert results.count("REJECTED") == 1

    records = first_store.get_recovery_records()

    assert len(records) == 1
    assert records[0]["state"] == "PREPARED"
    assert records[0]["active_component_id"] == "firewall-01"
    assert records[0]["standby_component_id"] == "firewall-02"

def test_unresolved_recovery_ownership_survives_database_restart(
    tmp_path,
):
    database_path = tmp_path / "recovery_restart.db"

    first_store = EventStore(database_path)

    first_store.create_recovery_record(
        recovery_id="recovery-restart-001",
        active_component_id="firewall-01",
        standby_component_id="firewall-02",
        formation="primary",
        layer_id=1,
        previous_status="healthy",
        reason="Testing ownership persistence across restart",
    )

    reopened_store = EventStore(database_path)

    record = reopened_store.get_recovery_record(
        "recovery-restart-001"
    )

    assert record is not None
    assert record["state"] == "PREPARED"

    with pytest.raises(ValueError):
        reopened_store.create_recovery_record(
            recovery_id="recovery-restart-002",
            active_component_id="firewall-03",
            standby_component_id="firewall-01",
            formation="primary",
            layer_id=1,
            previous_status="healthy",
            reason="Testing ownership after restart",
        )

    records = reopened_store.get_recovery_records()

    assert len(records) == 1
    assert records[0]["recovery_id"] == "recovery-restart-001"

def test_startup_rejects_legacy_database_with_conflicting_recovery_ownership(
    tmp_path,
):
    database_path = tmp_path / "legacy_recovery.db"

    connection = sqlite3.connect(database_path)

    try:
        connection.execute("""
            CREATE TABLE recovery_journal (
                recovery_id TEXT PRIMARY KEY,
                active_component_id TEXT NOT NULL,
                standby_component_id TEXT NOT NULL,
                formation TEXT NOT NULL,
                layer_id INTEGER NOT NULL,
                previous_status TEXT NOT NULL,
                state TEXT NOT NULL,
                reason TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)

        connection.executemany(
            """
            INSERT INTO recovery_journal (
                recovery_id,
                active_component_id,
                standby_component_id,
                formation,
                layer_id,
                previous_status,
                state,
                reason,
                created_at,
                updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    "legacy-recovery-001",
                    "firewall-01",
                    "firewall-02",
                    "primary",
                    1,
                    "healthy",
                    "PREPARED",
                    "Legacy recovery one",
                    "2026-11-27T00:00:00+00:00",
                    "2026-11-27T00:00:00+00:00",
                ),
                (
                    "legacy-recovery-002",
                    "firewall-03",
                    "firewall-01",
                    "primary",
                    1,
                    "healthy",
                    "PREPARED",
                    "Legacy recovery two",
                    "2026-11-27T00:01:00+00:00",
                    "2026-11-27T00:01:00+00:00",
                ),
            ],
        )

        connection.commit()

    finally:
        connection.close()

    with pytest.raises(
        RuntimeError,
        match="Conflicting unresolved ASLFR recovery ownership detected",
    ):
        EventStore(database_path)

    # Verify that startup detection did not rewrite recovery history.
    connection = sqlite3.connect(database_path)

    try:
        records = connection.execute("""
            SELECT recovery_id, state
            FROM recovery_journal
            ORDER BY recovery_id
        """).fetchall()
    finally:
        connection.close()

    assert records == [
        ("legacy-recovery-001", "PREPARED"),
        ("legacy-recovery-002", "PREPARED"),
    ]


def test_firewall_audit_migration_preserves_records_and_indexes(tmp_path):
    from contextlib import closing
    from unittest.mock import patch

    database_path = tmp_path / "legacy_firewall_audit.db"

    # Construct the surrounding legacy version-0 schema
    # without executing the new ACRR migration.
    with patch(
        "backend.app.core.event_store.migrate_version_zero_to_one",
        return_value=None,
    ):
        EventStore(database_path)

    with closing(sqlite3.connect(database_path)) as legacy_connection:
        assert legacy_connection.execute(
            "PRAGMA user_version"
        ).fetchone()[0] == 0

    # Replace the audit table with its previous schema, which did not
    # support the DENIED state.
    connection = sqlite3.connect(database_path)

    try:
        connection.execute("DROP TRIGGER IF EXISTS trg_firewall_audit_no_update")
        connection.execute("DROP TRIGGER IF EXISTS trg_firewall_audit_no_delete")
        connection.execute("DROP INDEX IF EXISTS idx_firewall_audit_action")
        connection.execute("DROP INDEX IF EXISTS idx_firewall_audit_state")
        connection.execute("DROP TABLE firewall_action_audit")

        connection.execute("""
            CREATE TABLE firewall_action_audit (
                audit_id TEXT PRIMARY KEY,
                action_id TEXT NOT NULL,
                state TEXT NOT NULL CHECK(state IN (
                    'PROPOSED', 'APPROVED', 'REJECTED',
                    'APPLIED', 'FAILED', 'ROLLED_BACK'
                )),
                action TEXT NOT NULL CHECK(action IN (
                    'BLOCK_HOST', 'REMOVE_BLOCK'
                )),
                target_ip TEXT NOT NULL,
                formation TEXT NOT NULL CHECK(
                    formation IN ('primary', 'secondary')
                ),
                component_id TEXT NOT NULL,
                layer_id INTEGER NOT NULL CHECK(layer_id = 1),
                policy_id TEXT NOT NULL,
                operator_id TEXT,
                details TEXT,
                created_at TEXT NOT NULL
            )
        """)

        # Reproduce the legacy indexes retaining their names when
        # the old table is renamed during migration.
        connection.execute("""
            CREATE INDEX idx_firewall_audit_action
            ON firewall_action_audit(action_id, created_at, audit_id)
        """)
        connection.execute("""
            CREATE INDEX idx_firewall_audit_state
            ON firewall_action_audit(state, created_at)
        """)

        connection.execute("""
            INSERT INTO firewall_action_audit (
                audit_id, action_id, state, action, target_ip,
                formation, component_id, layer_id, policy_id,
                operator_id, details, created_at
            )
            VALUES (
                'legacy-audit-001', 'legacy-action-001', 'PROPOSED',
                'BLOCK_HOST', '192.0.2.10', 'primary',
                'L1-PRIMARY-ACTIVE', 1, 'legacy-policy',
                NULL, 'Legacy proposal', '2026-01-01T00:00:00+00:00'
            )
        """)

        connection.commit()
    finally:
        connection.close()

    # Startup must migrate the old firewall table and
    # upgrade the complete database to ACRR schema version 1.
    EventStore(database_path)

    with closing(sqlite3.connect(database_path)) as migrated_connection:
        assert migrated_connection.execute(
            "PRAGMA user_version"
        ).fetchone()[0] == 1

    connection = sqlite3.connect(database_path)

    try:
        record = connection.execute("""
            SELECT audit_id, action_id, state, details
            FROM firewall_action_audit
            WHERE action_id = 'legacy-action-001'
        """).fetchone()

        assert record == (
            "legacy-audit-001",
            "legacy-action-001",
            "PROPOSED",
            "Legacy proposal",
        )

        indexes = {
            row[0]
            for row in connection.execute("""
                SELECT name
                FROM sqlite_master
                WHERE type = 'index'
                  AND tbl_name = 'firewall_action_audit'
            """)
        }

        assert "idx_firewall_audit_action" in indexes
        assert "idx_firewall_audit_state" in indexes

        legacy_table = connection.execute("""
            SELECT 1
            FROM sqlite_master
            WHERE type = 'table'
              AND name = 'firewall_action_audit_legacy'
        """).fetchone()

        assert legacy_table is None

    finally:
        connection.close()

@pytest.mark.parametrize(
    "event_data",
    [
        '{"event_id":"first","event_id":"second"}',
        '{"payload":{"value":1,"value":2}}',
        '{"payload":{"value":NaN}}',
        '{"payload":{"value":Infinity}}',
        '{"payload":{"value":-Infinity}}',
    ],
)
def test_deserialize_event_rejects_non_strict_json(event_data):
    with pytest.raises(ValueError, match="Stored event data is invalid"):
        EventStore._deserialize_event(event_data)
