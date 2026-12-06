"""Permanent firewall health observation regression tests."""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
from itertools import product
import hashlib
import json

import pytest

from backend.app.core.firewall_health import (
    FirewallHealthEvidence,
    FirewallHealthEvaluator,
)
from backend.app.models.health_models import (
    HealthDomain,
    HealthState,
)

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)

FIELDS = (
    "backend_available",
    "ruleset_readable",
    "policy_consistent",
    "enforcement_verified",
)


def evidence(**changes):
    values = dict.fromkeys(FIELDS, True)
    values["observed_at"] = NOW
    values.update(changes)
    return FirewallHealthEvidence(**values)


def evaluate(item=None, **changes):
    values = {
        "component_id": "L1-PRIMARY-ACTIVE",
        "observer_id": "laboratory-observer",
    }
    values.update(changes)

    return FirewallHealthEvaluator.evaluate(
        evidence() if item is None else item,
        **values,
    )


@pytest.mark.parametrize(
    "backend,readable,consistent,enforced",
    list(product([True, False, None], repeat=4)),
)
def test_complete_health_matrix(
    backend, readable, consistent, enforced
):
    item = evidence(
        backend_available=backend,
        ruleset_readable=readable,
        policy_consistent=consistent,
        enforcement_verified=enforced,
    )

    if backend is False or enforced is False:
        expected = HealthState.UNAVAILABLE
    elif readable is False or consistent is False:
        expected = HealthState.DEGRADED
    elif None in (backend, readable, consistent, enforced):
        expected = HealthState.INDETERMINATE
    else:
        expected = HealthState.HEALTHY

    assert evaluate(item).state is expected


@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize("value", [0, 1, "true", [], {}])
def test_invalid_boolean_evidence(field, value):
    with pytest.raises(ValueError):
        evidence(**{field: value})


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
        item.backend_available = False


def test_detached_payload():
    item = evidence()
    payload = item.payload()
    payload["policy_consistent"] = False
    assert item.policy_consistent is True


def test_deterministic_digest():
    assert evidence().evidence_digest == evidence().evidence_digest


def test_canonical_digest():
    item = evidence()
    encoded = json.dumps(
        item.payload(),
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    expected = hashlib.sha256(
        b"VYURAX:FIREWALL:HEALTH:V1"
        + bytes([0])
        + encoded
    ).hexdigest()

    assert item.evidence_digest == expected


@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize("value", [False, None])
def test_digest_binds_health_fields(field, value):
    original = evidence()
    changed = replace(original, **{field: value})
    assert original.evidence_digest != changed.evidence_digest


def test_digest_binds_timestamp():
    assert evidence().evidence_digest != evidence(
        observed_at=NOW + timedelta(seconds=1)
    ).evidence_digest


def test_timezone_normalization():
    offset = timezone(timedelta(hours=5, minutes=30))
    item = evidence(observed_at=NOW.astimezone(offset))

    assert item.observed_at.tzinfo is timezone.utc
    assert item.evidence_digest == evidence().evidence_digest


def test_observation_binding():
    item = evidence()
    result = evaluate(item)

    assert result.domain is HealthDomain.FIREWALL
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
    observation = evaluate()

    assert observation.effective_state(
        NOW + timedelta(seconds=60),
        timedelta(seconds=60),
    ) is HealthState.HEALTHY

    assert observation.effective_state(
        NOW + timedelta(seconds=61),
        timedelta(seconds=60),
    ) is HealthState.STALE


def test_unknown_enforcement_is_not_healthy():
    assert evaluate(
        evidence(enforcement_verified=None)
    ).state is HealthState.INDETERMINATE


def test_no_operational_authority():
    for name in (
        "execute", "apply", "flush_rules",
        "modify_firewall", "set_component_status",
    ):
        assert not hasattr(FirewallHealthEvaluator, name)
