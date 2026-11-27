import json
import os

import pytest

from backend.app.core.suricata_adapter import SuricataEVEReader, SuricataTelemetryAdapter


@pytest.fixture
def eve_file(tmp_path):
    return tmp_path / "eve.json"


def write_record(file_path, record):
    with open(file_path, "ab") as eve_file:
        eve_file.write(json.dumps(record).encode("utf-8") + b"\n")


def test_reader_reads_complete_json_records(eve_file):
    write_record(eve_file, {"event_type": "alert", "src_ip": "192.0.2.10"})
    write_record(eve_file, {"event_type": "flow"})

    reader = SuricataEVEReader()
    result = reader.read_new_records(eve_file)

    assert len(result["records"]) == 2
    assert result["records"][0]["event_type"] == "alert"
    assert result["records"][1]["event_type"] == "flow"
    assert result["errors"] == []


def test_reader_does_not_repeat_records(eve_file):
    write_record(eve_file, {"event_type": "alert"})

    reader = SuricataEVEReader()

    first = reader.read_new_records(eve_file)
    second = reader.read_new_records(eve_file)

    assert len(first["records"]) == 1
    assert second["records"] == []
    assert second["errors"] == []


def test_reader_reads_only_newly_appended_records(eve_file):
    write_record(eve_file, {"event_type": "alert"})

    reader = SuricataEVEReader()
    first = reader.read_new_records(eve_file)

    write_record(eve_file, {"event_type": "anomaly"})
    second = reader.read_new_records(eve_file)

    assert len(first["records"]) == 1
    assert len(second["records"]) == 1
    assert second["records"][0]["event_type"] == "anomaly"


def test_reader_preserves_incomplete_final_line(eve_file):
    eve_file.write_bytes(b'{"event_type":"alert"')

    reader = SuricataEVEReader()
    first = reader.read_new_records(eve_file)

    assert first["records"] == []
    assert first["errors"] == []
    assert first["next_offset"] == 0

    with open(eve_file, "ab") as output:
        output.write(b"}\n")

    second = reader.read_new_records(eve_file)

    assert second["records"] == [{"event_type": "alert"}]
    assert second["errors"] == []


def test_reader_rejects_malformed_json_and_continues(eve_file):
    eve_file.write_bytes(
        b'{"event_type":\n'
        b'{"event_type":"alert"}\n'
    )

    result = SuricataEVEReader().read_new_records(eve_file)

    assert result["records"] == [{"event_type": "alert"}]
    assert len(result["errors"]) == 1
    assert result["errors"][0]["error"] == "Malformed EVE JSON record."


@pytest.mark.parametrize("raw_record", [b"[]\n", b'"alert"\n', b"123\n", b"null\n"])
def test_reader_rejects_non_object_json_records(eve_file, raw_record):
    eve_file.write_bytes(raw_record)

    result = SuricataEVEReader().read_new_records(eve_file)

    assert result["records"] == []
    assert len(result["errors"]) == 1
    assert result["errors"][0]["error"] == (
        "EVE JSON record must be an object."
    )


def test_reader_rejects_oversized_record_and_continues(eve_file):
    reader = SuricataEVEReader(max_line_bytes=32)

    eve_file.write_bytes(
        b'{"event_type":"alert","padding":"12345678901234567890"}\n'
        b'{"event_type":"flow"}\n'
    )

    result = reader.read_new_records(eve_file)

    assert result["records"] == [{"event_type": "flow"}]
    assert len(result["errors"]) == 1
    assert result["errors"][0]["error"] == (
        "EVE record exceeds maximum line size."
    )


def test_reader_discards_oversized_incomplete_record(eve_file):
    reader = SuricataEVEReader(max_line_bytes=32)

    eve_file.write_bytes(b"x" * 40)

    result = reader.read_new_records(eve_file)

    assert result["records"] == []
    assert len(result["errors"]) == 1
    assert result["next_offset"] == 40

    with open(eve_file, "ab") as output:
        output.write(b"\n")
        output.write(b'{"event_type":"alert"}\n')

    next_result = reader.read_new_records(eve_file)

    assert next_result["records"] == [{"event_type": "alert"}]


def test_reader_resets_after_file_truncation(eve_file):
    write_record(eve_file, {"event_type": "alert"})

    reader = SuricataEVEReader()
    reader.read_new_records(eve_file)

    eve_file.write_bytes(b'{"event_type":"flow"}\n')

    result = reader.read_new_records(eve_file)

    assert result["records"] == [{"event_type": "flow"}]


def test_reader_resets_after_log_rotation(eve_file, tmp_path):
    write_record(eve_file, {"event_type": "alert"})

    reader = SuricataEVEReader()
    reader.read_new_records(eve_file)

    replacement = tmp_path / "eve.json.rotated"
    write_record(replacement, {"event_type": "anomaly"})
    os.replace(replacement, eve_file)

    result = reader.read_new_records(eve_file)

    assert result["records"] == [{"event_type": "anomaly"}]


def test_reader_rejects_invalid_maximum_line_size():
    with pytest.raises(ValueError):
        SuricataEVEReader(max_line_bytes=0)

    with pytest.raises(ValueError):
        SuricataEVEReader(max_line_bytes=True)


def test_reader_rejects_invalid_file_path():
    reader = SuricataEVEReader()

    with pytest.raises(ValueError):
        reader.read_new_records(123)


def test_reader_rejects_missing_file(tmp_path):
    reader = SuricataEVEReader()

    with pytest.raises(OSError):
        reader.read_new_records(tmp_path / "missing-eve.json")


def test_reader_reset_clears_checkpoint(eve_file):
    write_record(eve_file, {"event_type": "alert"})

    reader = SuricataEVEReader()
    reader.read_new_records(eve_file)
    reader.reset()

    result = reader.read_new_records(eve_file)

    assert len(result["records"]) == 1
    assert reader.offset == eve_file.stat().st_size


@pytest.mark.parametrize(
    "raw_record",
    [
        b'{"event_type":"alert","value":NaN}\n',
        b'{"event_type":"alert","value":Infinity}\n',
        b'{"event_type":"alert","value":-Infinity}\n',
    ],
)
def test_reader_rejects_non_standard_json_constants(eve_file, raw_record):
    eve_file.write_bytes(raw_record)

    result = SuricataEVEReader().read_new_records(eve_file)

    assert result["records"] == []
    assert len(result["errors"]) == 1
    assert result["errors"][0]["error"] == "Malformed EVE JSON record."


def test_reader_rejects_duplicate_json_keys(eve_file):
    eve_file.write_bytes(
        b'{"event_type":"alert","event_type":"flow"}\n'
    )

    result = SuricataEVEReader().read_new_records(eve_file)

    assert result["records"] == []
    assert len(result["errors"]) == 1
    assert result["errors"][0]["error"] == "Malformed EVE JSON record."


def test_reader_accepts_valid_nested_json(eve_file):
    eve_file.write_bytes(
        b'{"event_type":"alert","alert":{"severity":2,"signature":"test"}}\n'
    )

    result = SuricataEVEReader().read_new_records(eve_file)

    assert result["records"] == [
        {
            "event_type": "alert",
            "alert": {"severity": 2, "signature": "test"},
        }
    ]
    assert result["errors"] == []


from backend.app.core.event_manager import EventManager
from backend.app.core.event_store import EventStore
from backend.app.core.component_manager import (
    ComponentManager,
    ComponentRole,
    ComponentStatus,
    Formation,
    SecurityComponent,
)


TEST_SECRET = b"VYURAX_TEST_SECRET_32_BYTES_LONG!!"


@pytest.fixture
def telemetry_dependencies(tmp_path):
    event_store = EventStore(tmp_path / "suricata_test.db")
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
def valid_suricata_alert():
    return {
        "timestamp": "2026-11-27T10:00:00.000000+0000",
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
        "untrusted_extra_field": "must not be forwarded",
    }


def test_suricata_alert_creates_authenticated_layer_one_event(
    telemetry_dependencies,
    valid_suricata_alert,
):
    adapter, event_manager, _, _ = telemetry_dependencies

    event = adapter.ingest_record(valid_suricata_alert)

    assert event is not None
    assert event.source_formation == "primary"
    assert event.target_formation == "secondary"
    assert event.layer_id == 1
    assert event.event_type == "suricata.alert"
    assert event.severity == "high"
    assert event.component_id == "L1-PRIMARY-ACTIVE"
    assert event.signature == event_manager._calculate_signature(event)


def test_suricata_alert_is_persisted_in_shared_outbox(
    telemetry_dependencies,
    valid_suricata_alert,
):
    adapter, _, event_store, _ = telemetry_dependencies

    event = adapter.ingest_record(valid_suricata_alert)

    pending = event_store.get_pending_events()

    assert len(pending) == 1
    assert pending[0].event_id == event.event_id
    assert pending[0].signature == event.signature


def test_suricata_payload_contains_only_allowlisted_fields(
    telemetry_dependencies,
    valid_suricata_alert,
):
    adapter, _, _, _ = telemetry_dependencies

    event = adapter.ingest_record(valid_suricata_alert)

    assert "untrusted_extra_field" not in event.payload
    assert event.payload["sensor_id"] == "suricata-primary-01"
    assert event.payload["src_ip"] == "192.0.2.10"
    assert event.payload["dest_ip"] == "198.51.100.20"
    assert event.payload["sensor_timestamp"].startswith(
        "2026-11-27T10:00:00"
    )


def test_non_alert_eve_record_is_ignored(
    telemetry_dependencies,
):
    adapter, _, event_store, _ = telemetry_dependencies

    assert adapter.ingest_record({
        "event_type": "flow",
        "src_ip": "192.0.2.10",
    }) is None

    assert event_store.get_pending_events() == []


@pytest.mark.parametrize(
    "field,value",
    [
        ("src_ip", "not-an-ip"),
        ("dest_ip", "192.0.2.0/24"),
        ("src_port", -1),
        ("dest_port", 65536),
    ],
)
def test_invalid_network_fields_are_rejected(
    telemetry_dependencies,
    valid_suricata_alert,
    field,
    value,
):
    adapter, _, event_store, _ = telemetry_dependencies
    valid_suricata_alert[field] = value

    with pytest.raises(ValueError):
        adapter.ingest_record(valid_suricata_alert)

    assert event_store.get_pending_events() == []


@pytest.mark.parametrize("severity", [0, 5, -1, True, "2", None])
def test_invalid_alert_severity_is_rejected(
    telemetry_dependencies,
    valid_suricata_alert,
    severity,
):
    adapter, _, event_store, _ = telemetry_dependencies
    valid_suricata_alert["alert"]["severity"] = severity

    with pytest.raises(ValueError):
        adapter.ingest_record(valid_suricata_alert)

    assert event_store.get_pending_events() == []


def test_naive_sensor_timestamp_is_rejected(
    telemetry_dependencies,
    valid_suricata_alert,
):
    adapter, _, event_store, _ = telemetry_dependencies
    valid_suricata_alert["timestamp"] = "2026-11-27T10:00:00"

    with pytest.raises(ValueError):
        adapter.ingest_record(valid_suricata_alert)

    assert event_store.get_pending_events() == []


def test_unregistered_component_is_rejected(tmp_path):
    event_store = EventStore(tmp_path / "unregistered.db")
    component_manager = ComponentManager()

    with pytest.raises(ValueError):
        SuricataTelemetryAdapter(
            event_manager=EventManager("primary", TEST_SECRET),
            event_store=event_store,
            component_manager=component_manager,
            sensor_id="suricata-primary-01",
            component_id="UNKNOWN-COMPONENT",
        )


def test_unhealthy_component_cannot_emit_telemetry(tmp_path):
    event_store = EventStore(tmp_path / "unhealthy.db")
    component_manager = ComponentManager()

    component_manager.register(
        SecurityComponent(
            component_id="L1-PRIMARY-ACTIVE",
            layer_id=1,
            formation=Formation.PRIMARY,
            function="external_perimeter_defense",
            role=ComponentRole.ACTIVE,
            status=ComponentStatus.COMPROMISED,
            config_verified=True,
        )
    )

    with pytest.raises(ValueError):
        SuricataTelemetryAdapter(
            event_manager=EventManager("primary", TEST_SECRET),
            event_store=event_store,
            component_manager=component_manager,
            sensor_id="suricata-primary-01",
            component_id="L1-PRIMARY-ACTIVE",
        )

def test_reader_returns_exact_record_offsets(eve_file):
    first_record = json.dumps(
        {"event_type": "alert"}
    ).encode("utf-8") + b"\n"

    second_record = json.dumps(
        {"event_type": "flow"}
    ).encode("utf-8") + b"\n"

    eve_file.write_bytes(first_record + second_record)

    result = SuricataEVEReader().read_new_records(eve_file)

    assert result["record_offsets"] == [
        {
            "start_offset": 0,
            "end_offset": len(first_record),
        },
        {
            "start_offset": len(first_record),
            "end_offset": len(first_record) + len(second_record),
        },
    ]


def test_reader_returns_file_identity(eve_file):
    write_record(eve_file, {"event_type": "alert"})

    result = SuricataEVEReader().read_new_records(eve_file)
    stat = eve_file.stat()

    assert result["file_identity"] == (
        stat.st_dev,
        stat.st_ino,
    )


def test_reader_offsets_exclude_rejected_records(eve_file):
    valid_record = (
        json.dumps({"event_type": "alert"}).encode("utf-8") + b"\n"
    )
    malformed_record = b'{"event_type":\n'
    second_valid_record = (
        json.dumps({"event_type": "flow"}).encode("utf-8") + b"\n"
    )

    eve_file.write_bytes(
        valid_record + malformed_record + second_valid_record
    )

    result = SuricataEVEReader().read_new_records(eve_file)

    assert len(result["records"]) == 2
    assert result["record_offsets"] == [
        {
            "start_offset": 0,
            "end_offset": len(valid_record),
        },
        {
            "start_offset": len(valid_record) + len(malformed_record),
            "end_offset": (
                len(valid_record)
                + len(malformed_record)
                + len(second_valid_record)
            ),
        },
    ]
    assert len(result["errors"]) == 1


def test_reader_does_not_report_incomplete_record_offset(eve_file):
    complete_record = (
        json.dumps({"event_type": "alert"}).encode("utf-8") + b"\n"
    )

    eve_file.write_bytes(complete_record + b'{"event_type":"flow"')

    result = SuricataEVEReader().read_new_records(eve_file)

    assert len(result["records"]) == 1
    assert result["record_offsets"] == [
        {
            "start_offset": 0,
            "end_offset": len(complete_record),
        }
    ]
    assert result["next_offset"] == len(complete_record)


def test_reader_verifies_unchanged_processed_prefix(eve_file):
    first = json.dumps({"event_type": "flow"}).encode() + b"\n"
    second = json.dumps({"event_type": "alert"}).encode() + b"\n"
    eve_file.write_bytes(first + second)

    import hashlib

    records = [{
        "start_offset": 0,
        "end_offset": len(first),
        "record_hash": hashlib.sha256(first).hexdigest(),
        "outcome": "IGNORED",
    }]

    reader = SuricataEVEReader()
    identity = reader.verify_checkpoint(
        eve_file, len(first), records
    )

    assert identity == (eve_file.stat().st_dev, eve_file.stat().st_ino)


def test_reader_rejects_same_inode_rewritten_prefix(eve_file):
    import hashlib

    original = b'{"event_type":"flow"}\n'
    eve_file.write_bytes(original)

    records = [{
        "start_offset": 0,
        "end_offset": len(original),
        "record_hash": hashlib.sha256(original).hexdigest(),
        "outcome": "IGNORED",
    }]

    replacement = b'{"event_type":"http"}\n'
    assert len(replacement) == len(original)
    eve_file.write_bytes(replacement)

    with pytest.raises(ValueError, match="prefix has changed"):
        SuricataEVEReader().verify_checkpoint(
            eve_file, len(original), records
        )


def test_reader_rejects_incomplete_processed_history(eve_file):
    first = b'{"event_type":"flow"}\n'
    second = b'{"event_type":"alert"}\n'
    eve_file.write_bytes(first + second)

    import hashlib

    records = [{
        "start_offset": 0,
        "end_offset": len(first),
        "record_hash": hashlib.sha256(first).hexdigest(),
        "outcome": "IGNORED",
    }]

    with pytest.raises(ValueError, match="history is incomplete"):
        SuricataEVEReader().verify_checkpoint(
            eve_file, len(first) + len(second), records
        )


@pytest.mark.parametrize(
    "event_type",
    ["flow", "stats", "dns", "http", "tls", "anomaly"],
)
def test_non_alert_suricata_event_types_are_ignored(
    telemetry_dependencies,
    event_type,
):
    adapter, _, event_store, _ = telemetry_dependencies

    assert adapter.ingest_record({
        "event_type": event_type,
    }) is None

    assert event_store.get_pending_events() == []
