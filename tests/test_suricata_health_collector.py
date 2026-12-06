"""Permanent read-only Suricata collector regression tests."""

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os

import pytest

from backend.app.core.suricata_health_collector import (
    SuricataHealthCollector,
    MAX_READ_BYTES,
)
from backend.app.core.suricata_health import (
    SuricataHealthEvaluator,
)
from backend.app.models.health_models import HealthState


NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


def record(timestamp=NOW):
    return (
        json.dumps({
            "event_type": "stats",
            "timestamp": timestamp.isoformat(),
        }).encode() + b"\n"
    )


def collect(path, **changes):
    values = {"observed_at": NOW}
    values.update(changes)

    return SuricataHealthCollector(path).collect(**values)


def evaluate(evidence):
    return SuricataHealthEvaluator.evaluate(
        evidence,
        component_id="L1-PRIMARY-ACTIVE",
        observer_id="laboratory-observer",
        max_telemetry_age=timedelta(seconds=60),
    )


def test_valid_telemetry(tmp_path):
    path = tmp_path / "eve.json"
    path.write_bytes(record())

    evidence = collect(
        path,
        process_running=True,
        configuration_valid=True,
    )

    assert evidence.telemetry_readable is True
    assert evidence.last_telemetry_at == NOW
    assert evaluate(evidence).state is HealthState.HEALTHY


def test_empty_telemetry_is_not_healthy(tmp_path):
    path = tmp_path / "eve.json"
    path.touch()

    evidence = collect(
        path,
        process_running=True,
        configuration_valid=True,
    )

    assert evidence.telemetry_readable is True
    assert evidence.last_telemetry_at is None
    assert evaluate(evidence).state is HealthState.INDETERMINATE


def test_missing_file(tmp_path):
    evidence = collect(tmp_path / "missing.json")

    assert evidence.telemetry_readable is False
    assert evidence.last_telemetry_at is None


def test_missing_external_measurements(tmp_path):
    path = tmp_path / "eve.json"
    path.write_bytes(record())

    evidence = collect(path)

    assert evidence.process_running is None
    assert evidence.configuration_valid is None
    assert evaluate(evidence).state is HealthState.INDETERMINATE


def test_stale_telemetry(tmp_path):
    path = tmp_path / "eve.json"
    path.write_bytes(record(NOW - timedelta(seconds=61)))

    evidence = collect(
        path,
        process_running=True,
        configuration_valid=True,
    )

    assert evaluate(evidence).state is HealthState.DEGRADED


def test_latest_valid_timestamp(tmp_path):
    path = tmp_path / "eve.json"

    path.write_bytes(
        record(NOW - timedelta(seconds=20))
        + record(NOW)
        + record(NOW - timedelta(seconds=10))
    )

    assert collect(path).last_telemetry_at == NOW


@pytest.mark.parametrize(
    "data",
    [
        b"not-json\n",
        b"[]\n",
        b"null\n",
        b"{}\n",
        b"\xff\n",
        b'{"timestamp":123,"event_type":"stats"}\n',
        b'{"timestamp":"invalid","event_type":"stats"}\n',
        b'{"timestamp":"2026-01-01","event_type":"stats"}\n',
        b'{"timestamp":"2026-01-01T00:00:00Z","event_type":""}\n',
        b'{"event_type":"stats","event_type":"alert"}\n',
        b'{"event_type":"stats","timestamp":NaN}\n',
    ],
)
def test_invalid_records(tmp_path, data):
    path = tmp_path / "eve.json"
    path.write_bytes(data)

    evidence = collect(path)

    assert evidence.telemetry_readable is False
    assert evidence.last_telemetry_at is None


def test_future_timestamp_rejected(tmp_path):
    path = tmp_path / "eve.json"
    path.write_bytes(record(NOW + timedelta(seconds=1)))

    evidence = collect(path)

    assert evidence.telemetry_readable is False
    assert evidence.last_telemetry_at is None


def test_partial_record_only(tmp_path):
    path = tmp_path / "eve.json"
    path.write_bytes(record().rstrip(b"\n"))

    assert collect(path).last_telemetry_at is None


def test_partial_final_record_ignored(tmp_path):
    path = tmp_path / "eve.json"
    path.write_bytes(record() + b'{"timestamp":')

    assert collect(path).last_telemetry_at == NOW


def test_bounded_tail(tmp_path):
    path = tmp_path / "eve.json"
    path.write_bytes(b"x" * 4096 + b"\n" + record())

    evidence = SuricataHealthCollector(
        path, max_bytes=256
    ).collect(observed_at=NOW)

    assert evidence.last_telemetry_at == NOW


def test_tail_without_complete_record(tmp_path):
    path = tmp_path / "eve.json"
    path.write_bytes(b"x" * 4096)

    evidence = SuricataHealthCollector(
        path, max_bytes=128
    ).collect(observed_at=NOW)

    assert evidence.last_telemetry_at is None


def test_symbolic_link_rejected(tmp_path):
    original = tmp_path / "original.json"
    original.write_bytes(record())

    alias = tmp_path / "alias.json"
    alias.symlink_to(original)

    assert collect(alias).telemetry_readable is False


def test_directory_rejected(tmp_path):
    assert collect(tmp_path).telemetry_readable is False


def test_fifo_rejected_without_blocking(tmp_path):
    path = tmp_path / "fifo"
    os.mkfifo(path)

    assert collect(path).telemetry_readable is False


@pytest.mark.parametrize(
    "value",
    [0, -1, True, None, "100", MAX_READ_BYTES + 1],
)
def test_invalid_read_limit(tmp_path, value):
    with pytest.raises(ValueError):
        SuricataHealthCollector(
            tmp_path / "eve.json", max_bytes=value
        )


@pytest.mark.parametrize(
    "value",
    ["eve.json", "../eve.json", "/tmp/../eve.json"],
)
def test_invalid_path(value):
    with pytest.raises(ValueError):
        SuricataHealthCollector(value)


@pytest.mark.parametrize(
    "value", [None, True, "now", datetime(2026, 1, 1)]
)
def test_invalid_observation_time(tmp_path, value):
    with pytest.raises(ValueError):
        collect(tmp_path / "eve.json", observed_at=value)


@pytest.mark.parametrize(
    "field", ["process_running", "configuration_valid"]
)
@pytest.mark.parametrize("value", [0, 1, "true", []])
def test_invalid_external_measurements(tmp_path, field, value):
    with pytest.raises(ValueError):
        collect(tmp_path / "eve.json", **{field: value})


def test_collection_preserves_file_contents(tmp_path):
    path = tmp_path / "eve.json"
    path.write_bytes(record())

    before = hashlib.sha256(path.read_bytes()).hexdigest()

    collect(path)

    assert hashlib.sha256(path.read_bytes()).hexdigest() == before


def test_explicit_stopped_sensor(tmp_path):
    path = tmp_path / "eve.json"
    path.write_bytes(record())

    evidence = collect(path, process_running=False)

    assert evaluate(evidence).state is HealthState.UNAVAILABLE


def test_no_operational_authority():
    for name in (
        "execute", "start_sensor", "stop_sensor",
        "modify_firewall", "set_component_status",
    ):
        assert not hasattr(SuricataHealthCollector, name)
