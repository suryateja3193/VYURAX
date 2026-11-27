import pytest

from backend.app.core.event_manager import EventManager
from backend.app.core.event_store import EventStore

TEST_SECRET = b"VYURAX_TEST_SECRET_32_BYTES_LONG!!"


@pytest.fixture
def event_store(tmp_path):
    return EventStore(tmp_path / "suricata_checkpoint.db")


@pytest.fixture
def security_event():
    return EventManager("primary", TEST_SECRET).create_event(
        target_formation="secondary",
        layer_id=1,
        event_type="suricata.alert",
        severity="HIGH",
        component_id="L1-PRIMARY-ACTIVE",
        payload={"sensor_id": "suricata-primary-01"},
    )


def test_missing_checkpoint_defaults_to_zero(event_store):
    assert event_store.get_suricata_checkpoint(
        "sensor-1", 1, 100
    ) == 0


def test_event_and_checkpoint_are_persisted_atomically(
    event_store, security_event
):
    assert event_store.process_suricata_record(
        sensor_id="sensor-1",
        device_id=1,
        inode_id=100,
        start_offset=0,
        end_offset=120,
        record_hash="a" * 64,
        outcome="EVENT_CREATED",
        event=security_event,
    ) is True

    assert event_store.get_suricata_checkpoint(
        "sensor-1", 1, 100
    ) == 120

    pending = event_store.get_pending_events()
    assert len(pending) == 1
    assert pending[0].event_id == security_event.event_id


def test_ignored_record_advances_checkpoint_without_event(event_store):
    assert event_store.process_suricata_record(
        sensor_id="sensor-1",
        device_id=1,
        inode_id=100,
        start_offset=0,
        end_offset=50,
        record_hash="b" * 64,
        outcome="IGNORED",
    ) is True

    assert event_store.get_suricata_checkpoint(
        "sensor-1", 1, 100
    ) == 50
    assert event_store.get_pending_events() == []


def test_rejected_record_advances_checkpoint_without_event(event_store):
    assert event_store.process_suricata_record(
        sensor_id="sensor-1",
        device_id=1,
        inode_id=100,
        start_offset=0,
        end_offset=40,
        record_hash="c" * 64,
        outcome="REJECTED",
    ) is True

    assert event_store.get_suricata_checkpoint(
        "sensor-1", 1, 100
    ) == 40
    assert event_store.get_pending_events() == []


def test_duplicate_record_does_not_create_duplicate_event(
    event_store, security_event
):
    arguments = {
        "sensor_id": "sensor-1",
        "device_id": 1,
        "inode_id": 100,
        "start_offset": 0,
        "end_offset": 120,
        "record_hash": "d" * 64,
        "outcome": "EVENT_CREATED",
        "event": security_event,
    }

    assert event_store.process_suricata_record(**arguments) is True
    assert event_store.process_suricata_record(**arguments) is False
    assert len(event_store.get_pending_events()) == 1


def test_checkpoint_rejects_out_of_order_record(
    event_store, security_event
):
    with pytest.raises(ValueError):
        event_store.process_suricata_record(
            sensor_id="sensor-1",
            device_id=1,
            inode_id=100,
            start_offset=10,
            end_offset=120,
            record_hash="e" * 64,
            outcome="EVENT_CREATED",
            event=security_event,
        )

    assert event_store.get_suricata_checkpoint(
        "sensor-1", 1, 100
    ) == 0
    assert event_store.get_pending_events() == []


def test_event_created_requires_event(event_store):
    with pytest.raises(ValueError):
        event_store.process_suricata_record(
            sensor_id="sensor-1",
            device_id=1,
            inode_id=100,
            start_offset=0,
            end_offset=50,
            record_hash="f" * 64,
            outcome="EVENT_CREATED",
        )


def test_non_event_outcome_rejects_event(event_store, security_event):
    with pytest.raises(ValueError):
        event_store.process_suricata_record(
            sensor_id="sensor-1",
            device_id=1,
            inode_id=100,
            start_offset=0,
            end_offset=50,
            record_hash="1" * 64,
            outcome="IGNORED",
            event=security_event,
        )


def test_checkpoint_survives_database_reopening(tmp_path):
    database_path = tmp_path / "suricata_restart.db"
    first_store = EventStore(database_path)

    first_store.process_suricata_record(
        sensor_id="sensor-1",
        device_id=1,
        inode_id=100,
        start_offset=0,
        end_offset=75,
        record_hash="2" * 64,
        outcome="IGNORED",
    )

    reopened_store = EventStore(database_path)

    assert reopened_store.get_suricata_checkpoint(
        "sensor-1", 1, 100
    ) == 75


def test_processed_record_lookup_returns_empty_list(event_store):
    assert event_store.get_suricata_processed_records(
        "sensor-1", 1, 100
    ) == []


def test_processed_record_lookup_returns_ordered_fingerprints(event_store):
    event_store.process_suricata_record(
        sensor_id="sensor-1",
        device_id=1,
        inode_id=100,
        start_offset=0,
        end_offset=50,
        record_hash="a" * 64,
        outcome="IGNORED",
    )

    event_store.process_suricata_record(
        sensor_id="sensor-1",
        device_id=1,
        inode_id=100,
        start_offset=50,
        end_offset=100,
        record_hash="b" * 64,
        outcome="REJECTED",
    )

    records = event_store.get_suricata_processed_records(
        "sensor-1", 1, 100
    )

    assert records == [
        {
            "start_offset": 0,
            "end_offset": 50,
            "record_hash": "a" * 64,
            "outcome": "IGNORED",
        },
        {
            "start_offset": 50,
            "end_offset": 100,
            "record_hash": "b" * 64,
            "outcome": "REJECTED",
        },
    ]
