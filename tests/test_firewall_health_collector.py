"""Permanent passive firewall collector regression tests."""

from datetime import datetime, timedelta, timezone
import hashlib
import json

import pytest

from backend.app.core.firewall_health_collector import (
    FirewallHealthCollector,
    MAX_SNAPSHOT_BYTES,
)
from backend.app.core.firewall_health import (
    FirewallHealthEvaluator,
)
from backend.app.models.health_models import HealthState

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)

SNAPSHOT = json.dumps({
    "nftables": [
        {"metainfo": {"version": "laboratory"}},
        {"table": {"family": "inet", "name": "laboratory"}},
    ]
}).encode()

DIGEST = hashlib.sha256(SNAPSHOT).hexdigest()


def collect(snapshot=SNAPSHOT, **changes):
    values = {"observed_at": NOW}
    values.update(changes)

    return FirewallHealthCollector().collect(
        snapshot, **values
    )


def evaluate(evidence):
    return FirewallHealthEvaluator.evaluate(
        evidence,
        component_id="L1-PRIMARY-ACTIVE",
        observer_id="laboratory-observer",
    )


def test_valid_snapshot():
    item = collect()

    assert item.ruleset_readable is True
    assert item.policy_consistent is None
    assert item.backend_available is None
    assert item.enforcement_verified is None


def test_fully_verified_evidence():
    item = collect(
        backend_available=True,
        expected_digest=DIGEST,
        enforcement_verified=True,
    )

    assert evaluate(item).state is HealthState.HEALTHY


def test_readability_does_not_prove_enforcement():
    item = collect(
        backend_available=True,
        expected_digest=DIGEST,
    )

    assert evaluate(item).state is HealthState.INDETERMINATE


def test_missing_snapshot():
    item = collect(None)

    assert item.ruleset_readable is None
    assert item.policy_consistent is None


def test_empty_snapshot():
    assert collect(b"").ruleset_readable is False


def test_empty_ruleset_not_automatically_healthy():
    item = collect(b'{"nftables":[]}')

    assert item.ruleset_readable is True
    assert evaluate(item).state is HealthState.INDETERMINATE


def test_matching_fingerprint():
    assert collect(
        expected_digest=DIGEST
    ).policy_consistent is True


def test_mismatching_fingerprint():
    item = collect(
        expected_digest="a" * 64,
        backend_available=True,
        enforcement_verified=True,
    )

    assert item.policy_consistent is False
    assert evaluate(item).state is HealthState.DEGRADED


def test_backend_unavailable():
    assert evaluate(
        collect(backend_available=False)
    ).state is HealthState.UNAVAILABLE


def test_enforcement_failure():
    assert evaluate(
        collect(enforcement_verified=False)
    ).state is HealthState.UNAVAILABLE


@pytest.mark.parametrize(
    "snapshot",
    [
        b"invalid",
        b"[]",
        b"null",
        b"{}",
        b"\xff",
        b'{"nftables":null}',
        b'{"nftables":{}}',
        b'{"nftables":[null]}',
        b'{"nftables":[{}]}',
        b'{"nftables":[{"table":null}]}',
        b'{"nftables":[{"table":{},"chain":{}}]}',
        b'{"nftables":[],"nftables":[]}',
        b'{"nftables":[{"table":{"x":NaN}}]}',
    ],
)
def test_invalid_snapshot(snapshot):
    item = collect(snapshot)

    assert item.ruleset_readable is False
    assert item.policy_consistent is None


@pytest.mark.parametrize(
    "value", ["snapshot", True, 1, [], {}, bytearray()]
)
def test_invalid_snapshot_type(value):
    with pytest.raises(ValueError):
        collect(value)


@pytest.mark.parametrize(
    "value",
    [0, -1, True, None, "100", MAX_SNAPSHOT_BYTES + 1],
)
def test_invalid_snapshot_limit(value):
    with pytest.raises(ValueError):
        FirewallHealthCollector(max_bytes=value)


def test_bounded_snapshot():
    item = FirewallHealthCollector(
        max_bytes=10
    ).collect(SNAPSHOT, observed_at=NOW)

    assert item.ruleset_readable is False


def test_exact_size_boundary():
    item = FirewallHealthCollector(
        max_bytes=len(SNAPSHOT)
    ).collect(SNAPSHOT, observed_at=NOW)

    assert item.ruleset_readable is True


@pytest.mark.parametrize(
    "value",
    [True, 1, "", "a" * 63, "a" * 65, "A" * 64, "g" * 64],
)
def test_invalid_expected_digest(value):
    with pytest.raises(ValueError):
        collect(expected_digest=value)


@pytest.mark.parametrize(
    "field", ["backend_available", "enforcement_verified"]
)
@pytest.mark.parametrize("value", [0, 1, "true", [], {}])
def test_invalid_external_evidence(field, value):
    with pytest.raises(ValueError):
        collect(**{field: value})


@pytest.mark.parametrize(
    "value", [None, True, "now", datetime(2026, 1, 1)]
)
def test_invalid_timestamp(value):
    with pytest.raises(ValueError):
        collect(observed_at=value)


def test_timestamp_normalization():
    offset = timezone(timedelta(hours=5, minutes=30))

    item = collect(observed_at=NOW.astimezone(offset))

    assert item.observed_at == NOW
    assert item.observed_at.tzinfo is timezone.utc


def test_invalid_snapshot_cannot_be_healthy():
    item = collect(
        b"invalid",
        backend_available=True,
        expected_digest=DIGEST,
        enforcement_verified=True,
    )

    assert evaluate(item).state is HealthState.DEGRADED


def test_no_operational_authority():
    for name in (
        "execute",
        "apply_rules",
        "modify_firewall",
        "flush_rules",
        "set_component_status",
    ):
        assert not hasattr(FirewallHealthCollector, name)
