import json

import pytest

from backend.app.core.component_manager import (
    ComponentManager,
    ComponentRole,
    ComponentStatus,
    Formation,
    SecurityComponent,
)
from backend.app.core.event_manager import EventManager
from backend.app.core.event_store import EventStore
from backend.app.core.suricata_adapter import SuricataTelemetryAdapter


TEST_SECRET = b"VYURAX_TEST_SECRET_32_BYTES_LONG!!"


@pytest.fixture
def ingestion_dependencies(tmp_path):
    event_store = EventStore(tmp_path / "suricata_ingestion.db")
    component_manager = ComponentManager()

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

    event_manager = EventManager("primary", TEST_SECRET)

    adapter = SuricataTelemetryAdapter(
        event_manager=event_manager,
        event_store=event_store,
        component_manager=component_manager,
        sensor_id="suricata-primary-01",
        component_id="L1-PRIMARY-ACTIVE",
    )

    return adapter, event_manager, event_store, component_manager


@pytest.fixture
def valid_alert():
    return {
        "timestamp": "2026-11-27T10:00:00+00:00",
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


def append_record(path, record):
    with open(path, "ab") as output:
        output.write(json.dumps(record).encode("utf-8") + b"\n")


def test_file_ingestion_processes_mixed_records(
    tmp_path,
    ingestion_dependencies,
    valid_alert,
):
    adapter, _, event_store, _ = ingestion_dependencies
    eve_file = tmp_path / "eve.json"

    append_record(eve_file, valid_alert)
    append_record(eve_file, {"event_type": "flow"})

    with open(eve_file, "ab") as output:
        output.write(b'{"event_type":\n')

    result = adapter.ingest_file(eve_file)

    assert result["events_created"] == 1
    assert result["ignored"] == 1
    assert result["rejected"] == 1
    assert result["duplicates"] == 0
    assert result["next_offset"] == eve_file.stat().st_size

    assert len(event_store.get_pending_events()) == 1


def test_file_ingestion_is_restart_safe(
    tmp_path,
    ingestion_dependencies,
    valid_alert,
):
    adapter, event_manager, event_store, component_manager = (
        ingestion_dependencies
    )
    eve_file = tmp_path / "eve.json"

    append_record(eve_file, valid_alert)

    first = adapter.ingest_file(eve_file)

    restarted_adapter = SuricataTelemetryAdapter(
        event_manager=event_manager,
        event_store=event_store,
        component_manager=component_manager,
        sensor_id="suricata-primary-01",
        component_id="L1-PRIMARY-ACTIVE",
    )

    second = restarted_adapter.ingest_file(eve_file)

    assert first["events_created"] == 1
    assert second["events_created"] == 0
    assert second["records_processed"] == 0
    assert len(event_store.get_pending_events()) == 1


def test_file_ingestion_preserves_incomplete_final_record(
    tmp_path,
    ingestion_dependencies,
    valid_alert,
):
    adapter, _, event_store, _ = ingestion_dependencies
    eve_file = tmp_path / "eve.json"

    complete_record = (
        json.dumps(valid_alert).encode("utf-8") + b"\n"
    )
    incomplete_record = b'{"event_type":"flow"'

    eve_file.write_bytes(complete_record + incomplete_record)

    first = adapter.ingest_file(eve_file)

    assert first["events_created"] == 1
    assert first["next_offset"] == len(complete_record)
    assert event_store.get_suricata_checkpoint(
        adapter.sensor_id,
        eve_file.stat().st_dev,
        eve_file.stat().st_ino,
    ) == len(complete_record)

    with open(eve_file, "ab") as output:
        output.write(b"}\n")

    second = adapter.ingest_file(eve_file)

    assert second["ignored"] == 1
    assert second["next_offset"] == eve_file.stat().st_size
    assert len(event_store.get_pending_events()) == 1


def test_file_ingestion_recovers_after_mid_batch_failure(
    tmp_path,
    ingestion_dependencies,
    valid_alert,
):
    adapter, _, event_store, _ = ingestion_dependencies
    eve_file = tmp_path / "eve.json"

    first_record = json.dumps(valid_alert).encode("utf-8") + b"\n"
    second_record = json.dumps({"event_type": "flow"}).encode("utf-8") + b"\n"
    third_record = json.dumps({"event_type": "dns"}).encode("utf-8") + b"\n"

    eve_file.write_bytes(first_record + second_record + third_record)

    original_process = event_store.process_suricata_record
    calls = 0

    def fail_on_second_record(**kwargs):
        nonlocal calls
        calls += 1

        if calls == 2:
            raise RuntimeError("Injected ingestion failure.")

        return original_process(**kwargs)

    event_store.process_suricata_record = fail_on_second_record

    with pytest.raises(RuntimeError, match="Injected ingestion failure"):
        adapter.ingest_file(eve_file)

    device_id = eve_file.stat().st_dev
    inode_id = eve_file.stat().st_ino

    assert event_store.get_suricata_checkpoint(
        adapter.sensor_id, device_id, inode_id
    ) == len(first_record)

    assert len(event_store.get_pending_events()) == 1

    event_store.process_suricata_record = original_process

    resumed = adapter.ingest_file(eve_file)

    assert resumed["ignored"] == 2
    assert resumed["events_created"] == 0
    assert resumed["next_offset"] == eve_file.stat().st_size
    assert len(event_store.get_pending_events()) == 1


def test_file_ingestion_rejects_same_inode_same_size_rewrite(
    tmp_path,
    ingestion_dependencies,
):
    adapter, _, event_store, _ = ingestion_dependencies
    eve_file = tmp_path / "eve.json"

    original = b'{"event_type":"flow"}\n'
    replacement = b'{"event_type":"http"}\n'

    assert len(original) == len(replacement)

    eve_file.write_bytes(original)
    original_identity = (eve_file.stat().st_dev, eve_file.stat().st_ino)

    first = adapter.ingest_file(eve_file)

    assert first["ignored"] == 1
    assert first["next_offset"] == len(original)

    eve_file.write_bytes(replacement)

    replacement_identity = (eve_file.stat().st_dev, eve_file.stat().st_ino)
    assert replacement_identity == original_identity
    assert eve_file.stat().st_size == len(original)

    with pytest.raises(ValueError, match="prefix has changed"):
        adapter.ingest_file(eve_file)

    assert event_store.get_suricata_checkpoint(
        adapter.sensor_id,
        original_identity[0],
        original_identity[1],
    ) == len(original)
