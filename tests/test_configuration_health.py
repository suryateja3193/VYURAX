"""Permanent configuration health regression tests."""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
from itertools import product
import hashlib
import json

import pytest

from backend.app.core.configuration_health import (
    ConfigurationHealthEvidence,
    ConfigurationHealthEvaluator,
)
from backend.app.models.health_models import (
    HealthDomain,
    HealthState,
)

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
EXPECTED = hashlib.sha256(b"accepted configuration").hexdigest()
DIFFERENT = hashlib.sha256(b"changed configuration").hexdigest()

FIELDS = (
    "configuration_readable",
    "permissions_verified",
    "schema_valid",
)


def evidence(**changes):
    values = {
        "expected_digest": EXPECTED,
        "observed_digest": EXPECTED,
        "configuration_readable": True,
        "permissions_verified": True,
        "schema_valid": True,
        "observed_at": NOW,
    }

    values.update(changes)

    return ConfigurationHealthEvidence(**values)


def evaluate(item=None, **changes):
    values = {
        "component_id": "L1-PRIMARY-ACTIVE",
        "observer_id": "laboratory-observer",
    }

    values.update(changes)

    return ConfigurationHealthEvaluator.evaluate(
        evidence() if item is None else item,
        **values,
    )


@pytest.mark.parametrize(
    "readable,permissions,schema",
    list(product([True, False, None], repeat=3)),
)
@pytest.mark.parametrize("observed", [EXPECTED, DIFFERENT, None])
def test_complete_integrity_matrix(
    readable, permissions, schema, observed
):
    values = {
        "configuration_readable": readable,
        "permissions_verified": permissions,
        "schema_valid": schema,
        "observed_digest": observed,
    }

    if readable is False and observed is not None:
        with pytest.raises(ValueError):
            evidence(**values)
        return

    item = evidence(**values)

    if readable is False:
        expected = HealthState.UNAVAILABLE
    elif observed == DIFFERENT:
        expected = HealthState.DEGRADED
    elif permissions is False or schema is False:
        expected = HealthState.DEGRADED
    elif None in (readable, permissions, schema, observed):
        expected = HealthState.INDETERMINATE
    else:
        expected = HealthState.HEALTHY

    assert evaluate(item).state is expected


@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize("value", [0, 1, "true", [], {}])
def test_invalid_boolean(field, value):
    with pytest.raises(ValueError):
        evidence(**{field: value})


@pytest.mark.parametrize(
    "field", ["expected_digest", "observed_digest"]
)
@pytest.mark.parametrize(
    "value", [True, 123, "", "a" * 63, "a" * 65,
              "A" * 64, "g" * 64, " " + "a" * 64],
)
def test_invalid_digest(field, value):
    with pytest.raises(ValueError):
        evidence(**{field: value})


def test_expected_digest_required():
    with pytest.raises(ValueError):
        evidence(expected_digest=None)


@pytest.mark.parametrize(
    "value",
    [None, True, 123, "now", datetime(2026, 1, 1)],
)
def test_invalid_timestamp(value):
    with pytest.raises(ValueError):
        evidence(observed_at=value)


@pytest.mark.parametrize("value", [False, {}, [], "evidence"])
def test_invalid_evidence(value):
    with pytest.raises(ValueError):
        evaluate(value)


def test_immutable_evidence():
    item = evidence()

    with pytest.raises(FrozenInstanceError):
        item.schema_valid = False


def test_detached_payload():
    item = evidence()
    payload = item.payload()
    payload["observed_digest"] = DIFFERENT
    assert item.observed_digest == EXPECTED


def test_canonical_digest():
    item = evidence()

    encoded = json.dumps(
        item.payload(),
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    assert item.evidence_digest == hashlib.sha256(
        b"VYURAX:CONFIGURATION:HEALTH:V1"
        + bytes([0])
        + encoded
    ).hexdigest()


@pytest.mark.parametrize(
    "field,value",
    [
        ("expected_digest", DIFFERENT),
        ("observed_digest", DIFFERENT),
        ("observed_digest", None),
        ("configuration_readable", None),
        ("permissions_verified", False),
        ("schema_valid", False),
        ("observed_at", NOW + timedelta(seconds=1)),
    ],
)
def test_digest_binds_evidence(field, value):
    original = evidence()
    changed = replace(original, **{field: value})
    assert original.evidence_digest != changed.evidence_digest


def test_timezone_normalization():
    offset = timezone(timedelta(hours=5, minutes=30))
    item = evidence(observed_at=NOW.astimezone(offset))
    assert item.observed_at.tzinfo is timezone.utc
    assert item.evidence_digest == evidence().evidence_digest


def test_observation_binding():
    item = evidence()
    result = evaluate(item)

    assert result.domain is HealthDomain.CONFIGURATION
    assert result.evidence_digest == item.evidence_digest
    assert result.observed_at == NOW
    assert result.component_id == "L1-PRIMARY-ACTIVE"
    assert result.observer_id == "laboratory-observer"


def test_secondary_component():
    assert evaluate(
        component_id="L1-SECONDARY-ACTIVE"
    ).component_id == "L1-SECONDARY-ACTIVE"


@pytest.mark.parametrize("field", ["component_id", "observer_id"])
def test_invalid_identity(field):
    with pytest.raises(ValueError):
        evaluate(**{field: ""})


def test_observation_freshness():
    result = evaluate()

    assert result.effective_state(
        NOW + timedelta(seconds=60),
        timedelta(seconds=60),
    ) is HealthState.HEALTHY

    assert result.effective_state(
        NOW + timedelta(seconds=61),
        timedelta(seconds=60),
    ) is HealthState.STALE


def test_no_operational_authority():
    for name in (
        "execute", "apply", "repair_configuration",
        "modify_permissions", "set_component_status",
    ):
        assert not hasattr(ConfigurationHealthEvaluator, name)
