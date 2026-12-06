"""Permanent regression tests for health collection integration."""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os

import pytest

from backend.app.core.health_collection_integration import (
    HealthCollectionInputs,
    HealthCollectionService,
)
from backend.app.core.suricata_health_collector import (
    SuricataHealthCollector,
)
from backend.app.core.firewall_health_collector import (
    FirewallHealthCollector,
)
from backend.app.core.configuration_health_collector import (
    ConfigurationHealthCollector,
)
from backend.app.core.health_integration import (
    IntegratedHealthAssessment,
)
from backend.app.models.health_models import (
    HealthDomain,
    HealthState,
)

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
LIMIT = timedelta(seconds=60)

CONFIGURATION = b"laboratory configuration\n"

SNAPSHOT = json.dumps({
    "nftables": [
        {"table": {"family": "inet", "name": "laboratory"}},
    ]
}).encode()

CONFIG_DIGEST = hashlib.sha256(CONFIGURATION).hexdigest()
FIREWALL_DIGEST = hashlib.sha256(SNAPSHOT).hexdigest()


def telemetry(timestamp=NOW):
    return (
        json.dumps({
            "event_type": "stats",
            "timestamp": timestamp.isoformat(),
        }).encode() + b"\n"
    )


@pytest.fixture
def laboratory(tmp_path):
    eve = tmp_path / "eve.json"
    eve.write_bytes(telemetry())

    config = tmp_path / "configuration.conf"
    config.write_bytes(CONFIGURATION)
    config.chmod(0o600)

    service = HealthCollectionService(
        suricata=SuricataHealthCollector(eve),
        firewall=FirewallHealthCollector(),
        configuration=ConfigurationHealthCollector(
            config,
            expected_digest=CONFIG_DIGEST,
            expected_uid=os.getuid(),
        ),
    )

    return service, eve, config


def inputs(**changes):
    values = {
        "component_id": "L1-PRIMARY-ACTIVE",
        "observer_id": "laboratory-observer",
        "observed_at": NOW,
        "max_observation_age": LIMIT,
        "max_telemetry_age": LIMIT,
        "process_running": True,
        "sensor_configuration_valid": True,
        "firewall_snapshot": SNAPSHOT,
        "firewall_backend_available": True,
        "firewall_expected_digest": FIREWALL_DIGEST,
        "firewall_enforcement_verified": True,
        "configuration_schema_valid": True,
    }

    values.update(changes)
    return HealthCollectionInputs(**values)


def assess(laboratory, **changes):
    return laboratory[0].collect(inputs(**changes))


def test_complete_healthy_assessment(laboratory):
    result = assess(laboratory)

    assert type(result) is IntegratedHealthAssessment
    assert result.state is HealthState.HEALTHY
    assert result.complete is True
    assert len(result.observations) == 3
    assert result.missing_domains == ()


def test_all_domains_present(laboratory):
    result = assess(laboratory)

    assert {item.domain for item in result.results} == set(HealthDomain)


@pytest.mark.parametrize(
    "field",
    [
        "process_running",
        "sensor_configuration_valid",
        "firewall_snapshot",
        "firewall_backend_available",
        "firewall_expected_digest",
        "firewall_enforcement_verified",
        "configuration_schema_valid",
    ],
)
def test_missing_measurement_not_healthy(laboratory, field):
    result = assess(laboratory, **{field: None})

    assert result.state is HealthState.INDETERMINATE


@pytest.mark.parametrize(
    "field",
    [
        "process_running",
        "firewall_backend_available",
        "firewall_enforcement_verified",
    ],
)
def test_unavailable_measurements(laboratory, field):
    result = assess(laboratory, **{field: False})

    assert result.state is HealthState.UNAVAILABLE


@pytest.mark.parametrize(
    "field",
    [
        "sensor_configuration_valid",
        "configuration_schema_valid",
    ],
)
def test_invalid_configuration_degrades_health(laboratory, field):
    result = assess(laboratory, **{field: False})

    assert result.state is HealthState.DEGRADED


def test_empty_telemetry(laboratory):
    laboratory[1].write_bytes(b"")

    assert assess(laboratory).state is HealthState.INDETERMINATE


def test_missing_telemetry(laboratory):
    laboratory[1].unlink()

    assert assess(laboratory).state is HealthState.DEGRADED


def test_stale_telemetry(laboratory):
    laboratory[1].write_bytes(
        telemetry(NOW - timedelta(seconds=61))
    )

    assert assess(laboratory).state is HealthState.DEGRADED


def test_freshness_boundary(laboratory):
    laboratory[1].write_bytes(
        telemetry(NOW - LIMIT)
    )

    assert assess(laboratory).state is HealthState.HEALTHY


def test_invalid_firewall_snapshot(laboratory):
    assert assess(
        laboratory,
        firewall_snapshot=b"invalid",
    ).state is HealthState.DEGRADED


def test_firewall_fingerprint_mismatch(laboratory):
    assert assess(
        laboratory,
        firewall_expected_digest="a" * 64,
    ).state is HealthState.DEGRADED


def test_configuration_fingerprint_mismatch(laboratory):
    laboratory[2].write_bytes(b"changed configuration")

    assert assess(laboratory).state is HealthState.DEGRADED


def test_missing_configuration(laboratory):
    laboratory[2].unlink()

    assert assess(laboratory).state is HealthState.UNAVAILABLE


def test_unavailable_priority(laboratory):
    laboratory[1].write_bytes(b"")

    result = assess(
        laboratory,
        firewall_backend_available=False,
    )

    assert result.state is HealthState.UNAVAILABLE


def test_shared_observation_identity(laboratory):
    result = assess(laboratory)

    for item in result.observations:
        assert item.component_id == "L1-PRIMARY-ACTIVE"
        assert item.observer_id == "laboratory-observer"
        assert item.observed_at == NOW


def test_secondary_component(laboratory):
    result = assess(
        laboratory,
        component_id="L1-SECONDARY-ACTIVE",
    )

    assert result.component_id == "L1-SECONDARY-ACTIVE"

    assert all(
        item.component_id == result.component_id
        for item in result.observations
    )


def test_deterministic_assessment(laboratory):
    first = assess(laboratory)
    second = assess(laboratory)

    assert first.assessment_id == second.assessment_id


def test_read_only_collection(laboratory):
    paths = laboratory[1:]

    before = [
        (path.read_bytes(), path.stat().st_mode,
         path.stat().st_mtime_ns)
        for path in paths
    ]

    assess(laboratory)

    after = [
        (path.read_bytes(), path.stat().st_mode,
         path.stat().st_mtime_ns)
        for path in paths
    ]

    assert before == after


@pytest.mark.parametrize(
    "field", ["component_id", "observer_id"]
)
@pytest.mark.parametrize(
    "value", [None, "", " ", " bad", True, 123, "x" * 257]
)
def test_invalid_identity(field, value):
    with pytest.raises(ValueError):
        inputs(**{field: value})


@pytest.mark.parametrize(
    "field",
    ["max_observation_age", "max_telemetry_age"],
)
@pytest.mark.parametrize(
    "value",
    [None, True, 60, timedelta(0), timedelta(seconds=-1)],
)
def test_invalid_threshold(field, value):
    with pytest.raises(ValueError):
        inputs(**{field: value})


@pytest.mark.parametrize(
    "field",
    [
        "process_running",
        "sensor_configuration_valid",
        "firewall_backend_available",
        "firewall_enforcement_verified",
        "configuration_schema_valid",
    ],
)
@pytest.mark.parametrize("value", [0, 1, "true", []])
def test_invalid_boolean(field, value):
    with pytest.raises(ValueError):
        inputs(**{field: value})


@pytest.mark.parametrize(
    "value", [None, True, "now", datetime(2026, 1, 1)]
)
def test_invalid_timestamp(value):
    with pytest.raises(ValueError):
        inputs(observed_at=value)


@pytest.mark.parametrize(
    "value", ["snapshot", True, [], {}, bytearray()]
)
def test_invalid_snapshot(value):
    with pytest.raises(ValueError):
        inputs(firewall_snapshot=value)


@pytest.mark.parametrize(
    "value",
    ["", True, 123, "a" * 63, "A" * 64, "g" * 64],
)
def test_invalid_digest(value):
    with pytest.raises(ValueError):
        inputs(firewall_expected_digest=value)


@pytest.mark.parametrize(
    "field", ["suricata", "firewall", "configuration"]
)
def test_invalid_collector(laboratory, field):
    with pytest.raises(ValueError):
        replace(laboratory[0], **{field: None})


@pytest.mark.parametrize("value", [None, True, {}, []])
def test_invalid_inputs(laboratory, value):
    with pytest.raises(ValueError):
        laboratory[0].collect(value)


def test_immutable_inputs():
    item = inputs()

    with pytest.raises(FrozenInstanceError):
        item.process_running = False


def test_immutable_service(laboratory):
    with pytest.raises(FrozenInstanceError):
        laboratory[0].suricata = None


def test_timezone_normalization(laboratory):
    offset = timezone(timedelta(hours=5, minutes=30))

    assert assess(
        laboratory,
        observed_at=NOW.astimezone(offset),
    ).assessment_id == assess(laboratory).assessment_id


def test_no_operational_authority():
    for name in (
        "execute",
        "recover",
        "rotate",
        "start_sensor",
        "modify_firewall",
        "set_component_status",
    ):
        assert not hasattr(HealthCollectionService, name)
