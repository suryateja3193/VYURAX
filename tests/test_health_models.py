"""Permanent tests for observational health contracts."""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
import hashlib
import json

import pytest

from backend.app.models.health_models import (
    HealthDomain,
    HealthObservation,
    HealthState,
)


NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
DIGEST = hashlib.sha256(b"laboratory evidence").hexdigest()


def observation(**changes):
    values = {
        "component_id": "L1-PRIMARY-ACTIVE",
        "domain": HealthDomain.SURICATA,
        "state": HealthState.HEALTHY,
        "observer_id": "laboratory-observer",
        "observed_at": NOW,
        "evidence_digest": DIGEST,
    }
    values.update(changes)
    return HealthObservation(**values)


def test_supported_domains():
    assert {item.value for item in HealthDomain} == {
        "SURICATA", "FIREWALL", "CONFIGURATION",
    }


def test_supported_states():
    assert {item.value for item in HealthState} == {
        "HEALTHY", "DEGRADED", "UNAVAILABLE",
        "STALE", "INDETERMINATE",
    }


@pytest.mark.parametrize("domain", list(HealthDomain))
def test_each_domain(domain):
    assert observation(domain=domain).domain is domain


@pytest.mark.parametrize(
    "state",
    [
        HealthState.HEALTHY,
        HealthState.DEGRADED,
        HealthState.UNAVAILABLE,
        HealthState.INDETERMINATE,
    ],
)
def test_observable_states(state):
    item = observation(state=state)
    assert item.effective_state(
        NOW, timedelta(seconds=60)
    ) is state


def test_stale_cannot_be_recorded():
    with pytest.raises(ValueError):
        observation(state=HealthState.STALE)


@pytest.mark.parametrize(
    "field",
    ["component_id", "observer_id"],
)
@pytest.mark.parametrize(
    "value",
    [
        None, 1, True, "", " ",
        " leading", "trailing ",
        "bad\nidentifier", "bad\x00identifier",
        "x" * 257,
    ],
)
def test_invalid_identifiers(field, value):
    with pytest.raises(ValueError):
        observation(**{field: value})


@pytest.mark.parametrize(
    "field,value",
    [
        ("domain", "SURICATA"),
        ("domain", None),
        ("domain", HealthState.HEALTHY),
        ("state", "HEALTHY"),
        ("state", None),
        ("state", HealthDomain.SURICATA),
    ],
)
def test_invalid_enum_values(field, value):
    with pytest.raises(ValueError):
        observation(**{field: value})


@pytest.mark.parametrize(
    "value",
    [
        None, True, 123, "",
        "a" * 63, "a" * 65,
        "A" * 64, "g" * 64,
        " " + "a" * 64,
    ],
)
def test_invalid_evidence_digest(value):
    with pytest.raises(ValueError):
        observation(evidence_digest=value)


@pytest.mark.parametrize(
    "value",
    [
        None, True, "2026-01-01",
        datetime(2026, 1, 1),
    ],
)
def test_invalid_timestamp(value):
    with pytest.raises(ValueError):
        observation(observed_at=value)


def test_utc_normalization():
    offset = timezone(timedelta(hours=5, minutes=30))
    item = observation(
        observed_at=NOW.astimezone(offset)
    )
    assert item.observed_at == NOW
    assert item.observed_at.tzinfo is timezone.utc
    assert item.observation_id == observation().observation_id


def test_observation_is_immutable():
    item = observation()
    with pytest.raises(FrozenInstanceError):
        item.state = HealthState.UNAVAILABLE


def test_payload_is_detached():
    item = observation()
    payload = item.payload()
    payload["state"] = "UNAVAILABLE"
    assert item.payload()["state"] == "HEALTHY"


def test_payload_contract():
    assert observation().payload() == {
        "schema_version": 1,
        "component_id": "L1-PRIMARY-ACTIVE",
        "domain": "SURICATA",
        "state": "HEALTHY",
        "observer_id": "laboratory-observer",
        "observed_at": NOW.isoformat(),
        "evidence_digest": DIGEST,
    }


def test_identity_is_deterministic():
    assert observation().observation_id == (
        observation().observation_id
    )


def test_identity_matches_canonical_digest():
    item = observation()
    encoded = json.dumps(
        item.payload(),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")

    expected = hashlib.sha256(
        b"VYURAX:HEALTH:OBSERVATION:V1"
        + bytes([0])
        + encoded
    ).hexdigest()

    assert item.observation_id == expected


@pytest.mark.parametrize(
    "field,value",
    [
        ("component_id", "L1-SECONDARY-ACTIVE"),
        ("observer_id", "another-observer"),
        ("domain", HealthDomain.FIREWALL),
        ("state", HealthState.DEGRADED),
        ("observed_at", NOW + timedelta(seconds=1)),
        ("evidence_digest", "b" * 64),
    ],
)
def test_identity_binds_every_observation_field(field, value):
    original = observation()
    changed = replace(original, **{field: value})
    assert changed.observation_id != original.observation_id


def test_fresh_observation():
    assert observation().effective_state(
        NOW + timedelta(seconds=59),
        timedelta(seconds=60),
    ) is HealthState.HEALTHY


def test_exact_freshness_boundary():
    assert observation().effective_state(
        NOW + timedelta(seconds=60),
        timedelta(seconds=60),
    ) is HealthState.HEALTHY


def test_expired_observation():
    item = observation()
    assert item.effective_state(
        NOW + timedelta(seconds=60, microseconds=1),
        timedelta(seconds=60),
    ) is HealthState.STALE
    assert item.state is HealthState.HEALTHY


@pytest.mark.parametrize(
    "value",
    [
        None, True, 60, "60",
        timedelta(0),
        timedelta(seconds=-1),
    ],
)
def test_invalid_freshness_threshold(value):
    with pytest.raises(ValueError):
        observation().effective_state(NOW, value)


@pytest.mark.parametrize(
    "value",
    [
        None, True, "now",
        datetime(2026, 1, 1),
    ],
)
def test_invalid_evaluation_timestamp(value):
    with pytest.raises(ValueError):
        observation().effective_state(
            value, timedelta(seconds=60)
        )


def test_future_observation_rejected():
    with pytest.raises(ValueError):
        observation().effective_state(
            NOW - timedelta(microseconds=1),
            timedelta(seconds=60),
        )


def test_freshness_does_not_change_identity():
    item = observation()
    identity = item.observation_id

    item.effective_state(
        NOW + timedelta(days=1),
        timedelta(seconds=60),
    )

    assert item.observation_id == identity


def test_no_operational_authority():
    item = observation()

    for name in (
        "execute",
        "apply",
        "authorize",
        "set_component_status",
        "activate_sensor",
        "modify_firewall",
    ):
        assert not hasattr(item, name)
