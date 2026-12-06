"""Permanent passive Suricata health regression tests."""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
from itertools import product

import pytest

from backend.app.core.suricata_health import (
    SuricataHealthEvidence,
    SuricataHealthEvaluator,
)
from backend.app.models.health_models import (
    HealthDomain,
    HealthState,
)

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
LIMIT = timedelta(seconds=60)


def evidence(**changes):
    values = {
        "process_running": True,
        "telemetry_readable": True,
        "configuration_valid": True,
        "last_telemetry_at": NOW,
        "observed_at": NOW,
    }
    values.update(changes)
    return SuricataHealthEvidence(**values)


def evaluate(item=None, **changes):
    values = {
        "component_id": "L1-PRIMARY-ACTIVE",
        "observer_id": "laboratory-observer",
        "max_telemetry_age": LIMIT,
    }
    values.update(changes)

    return SuricataHealthEvaluator.evaluate(
        evidence() if item is None else item,
        **values,
    )


@pytest.mark.parametrize(
    "running,readable,valid",
    list(product([True, False, None], repeat=3)),
)
def test_complete_boolean_state_matrix(running, readable, valid):
    item = evidence(
        process_running=running,
        telemetry_readable=readable,
        configuration_valid=valid,
    )

    if running is False:
        expected = HealthState.UNAVAILABLE
    elif readable is False or valid is False:
        expected = HealthState.DEGRADED
    elif None in (running, readable, valid):
        expected = HealthState.INDETERMINATE
    else:
        expected = HealthState.HEALTHY

    assert evaluate(item).state is expected


@pytest.mark.parametrize(
    "field",
    [
        "process_running",
        "telemetry_readable",
        "configuration_valid",
    ],
)
@pytest.mark.parametrize("value", [0, 1, "true", [], {}])
def test_invalid_boolean_evidence(field, value):
    with pytest.raises(ValueError):
        evidence(**{field: value})


@pytest.mark.parametrize(
    "field",
    ["observed_at", "last_telemetry_at"],
)
@pytest.mark.parametrize(
    "value", ["now", 1, True, datetime(2026, 1, 1)],
)
def test_invalid_timestamps(field, value):
    with pytest.raises(ValueError):
        evidence(**{field: value})


def test_missing_observation_timestamp():
    with pytest.raises(ValueError):
        evidence(observed_at=None)


def test_missing_telemetry():
    assert evaluate(
        evidence(last_telemetry_at=None)
    ).state is HealthState.INDETERMINATE


def test_future_telemetry():
    with pytest.raises(ValueError):
        evidence(last_telemetry_at=NOW + timedelta(seconds=1))


@pytest.mark.parametrize(
    "age,expected",
    [
        (0, HealthState.HEALTHY),
        (59, HealthState.HEALTHY),
        (60, HealthState.HEALTHY),
        (61, HealthState.DEGRADED),
        (3600, HealthState.DEGRADED),
    ],
)
def test_telemetry_freshness(age, expected):
    item = evidence(
        last_telemetry_at=NOW - timedelta(seconds=age)
    )
    assert evaluate(item).state is expected


@pytest.mark.parametrize(
    "value",
    [None, True, 60, "60", timedelta(0), timedelta(seconds=-1)],
)
def test_invalid_freshness_threshold(value):
    with pytest.raises(ValueError):
        evaluate(max_telemetry_age=value)


@pytest.mark.parametrize("value", [False, {}, [], "evidence"])
def test_invalid_evidence(value):
    with pytest.raises(ValueError):
        evaluate(value)


def test_immutable_evidence():
    item = evidence()
    with pytest.raises(FrozenInstanceError):
        item.process_running = False


def test_detached_payload():
    item = evidence()
    payload = item.payload()
    payload["process_running"] = False
    assert item.process_running is True


def test_deterministic_digest():
    assert evidence().evidence_digest == evidence().evidence_digest


@pytest.mark.parametrize(
    "field,value",
    [
        ("process_running", False),
        ("telemetry_readable", False),
        ("configuration_valid", False),
        ("last_telemetry_at", NOW - timedelta(seconds=1)),
        ("observed_at", NOW + timedelta(seconds=1)),
    ],
)
def test_digest_binds_fields(field, value):
    original = evidence()
    changed = replace(original, **{field: value})
    assert original.evidence_digest != changed.evidence_digest


def test_timezone_normalization():
    offset = timezone(timedelta(hours=5, minutes=30))
    item = evidence(
        observed_at=NOW.astimezone(offset),
        last_telemetry_at=NOW.astimezone(offset),
    )
    assert item.evidence_digest == evidence().evidence_digest


def test_observation_binding():
    item = evidence()
    result = evaluate(item)
    assert result.domain is HealthDomain.SURICATA
    assert result.evidence_digest == item.evidence_digest
    assert result.observed_at == item.observed_at
    assert result.component_id == "L1-PRIMARY-ACTIVE"


def test_secondary_observation():
    result = evaluate(component_id="L1-SECONDARY-ACTIVE")
    assert result.component_id == "L1-SECONDARY-ACTIVE"


def test_observation_expiration():
    result = evaluate()
    assert result.effective_state(
        NOW + timedelta(seconds=61), LIMIT
    ) is HealthState.STALE


@pytest.mark.parametrize(
    "field", ["component_id", "observer_id"],
)
def test_invalid_observation_identity(field):
    with pytest.raises(ValueError):
        evaluate(**{field: ""})


def test_no_operational_authority():
    for name in (
        "start_sensor", "stop_sensor", "execute",
        "modify_firewall", "set_component_status",
    ):
        assert not hasattr(SuricataHealthEvaluator, name)
