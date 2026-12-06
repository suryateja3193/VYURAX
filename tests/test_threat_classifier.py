"""Permanent threat observation and classification regressions."""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.models.threat_models import (
    NetworkProtocol,
    SignatureIdentity,
    ThreatCategory,
    ThreatObservation,
)

from backend.app.core.threat_classifier import (
    ClassificationState,
    ThreatClassificationRule,
    ThreatClassificationPolicy,
    ThreatClassifier,
    MAX_POLICY_RULES,
)

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
LIMIT = timedelta(seconds=60)

SIGNATURE = SignatureIdentity(1, 1000001, 1)
OTHER_SIGNATURE = SignatureIdentity(1, 1000002, 1)


def observation(**changes):
    values = {
        "component_id": "L1-PRIMARY-ACTIVE",
        "formation": "primary",
        "layer_id": 1,
        "component_generation": 2,
        "sensor_id": "laboratory-sensor",
        "observer_id": "laboratory-observer",
        "record_digest": "a" * 64,
        "event_at": NOW,
        "observed_at": NOW,
        "signature": SIGNATURE,
        "source_ip": "192.0.2.10",
        "destination_ip": "198.51.100.20",
        "protocol": NetworkProtocol.TCP,
        "source_port": 50000,
        "destination_port": 443,
        "reported_severity": 1,
    }

    values.update(changes)
    return ThreatObservation(**values)


def rule(
    signature=SIGNATURE,
    category=ThreatCategory.RECONNAISSANCE,
):
    return ThreatClassificationRule(
        signature=signature,
        category=category,
    )


def policy(**changes):
    values = {
        "policy_id": "laboratory-classification",
        "policy_version": "1",
        "rules": (rule(),),
    }

    values.update(changes)
    return ThreatClassificationPolicy(**values)


def classify(item=None, selected_policy=None, **changes):
    values = {
        "expected_component_id": "L1-PRIMARY-ACTIVE",
        "expected_formation": "primary",
        "expected_component_generation": 2,
        "expected_sensor_id": "laboratory-sensor",
        "expected_observer_id": "laboratory-observer",
        "evaluated_at": NOW,
        "max_age": LIMIT,
    }

    values.update(changes)

    return ThreatClassifier.classify(
        observation() if item is None else item,
        policy() if selected_policy is None else selected_policy,
        **values,
    )


def assert_no_authority(result):
    assert result.operational_evidence_authenticated is False
    assert result.compromise_confirmed is False
    assert result.defensive_execution_authorized is False
    assert result.automatic_recovery_authorized is False


@pytest.mark.parametrize(
    "category",
    [
        value for value in ThreatCategory
        if value is not ThreatCategory.UNKNOWN
    ],
)
def test_exact_signature_classification(category):
    result = classify(selected_policy=policy(
        rules=(rule(category=category),)
    ))

    assert result.state is ClassificationState.CLASSIFIED
    assert result.category is category
    assert_no_authority(result)


@pytest.mark.parametrize(
    "signature",
    [
        SignatureIdentity(2, 1000001, 1),
        SignatureIdentity(1, 1000002, 1),
        SignatureIdentity(1, 1000001, 2),
    ],
)
def test_exact_generator_signature_revision_required(signature):
    result = classify(
        observation(signature=signature)
    )

    assert result.state is ClassificationState.UNCLASSIFIED
    assert result.category is ThreatCategory.UNKNOWN
    assert_no_authority(result)


def test_empty_policy_leaves_observation_unclassified():
    result = classify(selected_policy=policy(rules=()))

    assert result.state is ClassificationState.UNCLASSIFIED
    assert result.category is ThreatCategory.UNKNOWN
    assert_no_authority(result)


@pytest.mark.parametrize(
    "field,value",
    [
        ("component_id", "L1-SECONDARY-ACTIVE"),
        ("formation", "secondary"),
        ("component_generation", 3),
        ("sensor_id", "another-sensor"),
        ("observer_id", "another-observer"),
    ],
)
def test_identity_mismatch_blocks(field, value):
    result = classify(observation(**{field: value}))

    assert result.state is ClassificationState.BLOCKED
    assert result.category is ThreatCategory.UNKNOWN
    assert_no_authority(result)


@pytest.mark.parametrize("age", [0, 1, 59, 60])
def test_freshness_boundary_inclusive(age):
    timestamp = NOW - timedelta(seconds=age)

    result = classify(observation(
        event_at=timestamp,
        observed_at=timestamp,
    ))

    assert result.state is ClassificationState.CLASSIFIED


@pytest.mark.parametrize("age", [61, 300, 3600])
def test_stale_event_with_fresh_observation_blocks(age):
    result = classify(observation(
        event_at=NOW - timedelta(seconds=age)
    ))

    assert result.state is ClassificationState.BLOCKED
    assert "STALE_EVENT" in result.reasons


def test_stale_observation_blocks():
    timestamp = NOW - timedelta(seconds=61)

    result = classify(observation(
        event_at=timestamp,
        observed_at=timestamp,
    ))

    assert result.state is ClassificationState.BLOCKED
    assert "STALE_OBSERVATION" in result.reasons


def test_future_observation_blocks():
    result = classify(observation(
        observed_at=NOW + timedelta(seconds=1)
    ))

    assert result.state is ClassificationState.BLOCKED
    assert "FUTURE_OBSERVATION" in result.reasons


def test_future_event_and_observation_block():
    timestamp = NOW + timedelta(seconds=1)

    result = classify(observation(
        event_at=timestamp,
        observed_at=timestamp,
    ))

    assert result.state is ClassificationState.BLOCKED
    assert "FUTURE_EVENT" in result.reasons


def test_event_cannot_follow_observation():
    with pytest.raises(ValueError):
        observation(event_at=NOW + timedelta(seconds=1))


@pytest.mark.parametrize(
    "field",
    ["component_id", "sensor_id", "observer_id"],
)
@pytest.mark.parametrize(
    "value", [None, "", " ", " bad", True, 1, "x" * 257]
)
def test_invalid_identifiers(field, value):
    with pytest.raises(ValueError):
        observation(**{field: value})


@pytest.mark.parametrize(
    "value", [None, True, "", "primary ", "unknown", 1]
)
def test_invalid_formation(value):
    with pytest.raises(ValueError):
        observation(formation=value)


@pytest.mark.parametrize(
    "value", [None, True, False, 0, 2, 8, -1, "1"]
)
def test_layer_one_only(value):
    with pytest.raises(ValueError):
        observation(layer_id=value)


@pytest.mark.parametrize(
    "value", [None, True, -1, 2**63, "2", 1.5]
)
def test_invalid_component_generation(value):
    with pytest.raises(ValueError):
        observation(component_generation=value)


@pytest.mark.parametrize(
    "value",
    [None, True, "", "a" * 63, "A" * 64, "g" * 64],
)
def test_invalid_record_digest(value):
    with pytest.raises(ValueError):
        observation(record_digest=value)


@pytest.mark.parametrize(
    "field", ["event_at", "observed_at"]
)
@pytest.mark.parametrize(
    "value", [None, True, "now", datetime(2026, 1, 1)]
)
def test_invalid_observation_time(field, value):
    with pytest.raises(ValueError):
        observation(**{field: value})


@pytest.mark.parametrize(
    "field",
    ["generator_id", "signature_id", "revision"],
)
@pytest.mark.parametrize(
    "value", [None, True, 0, -1, 2**32, "1", 1.5]
)
def test_invalid_signature_fields(field, value):
    values = {
        "generator_id": 1,
        "signature_id": 1000001,
        "revision": 1,
    }

    values[field] = value

    with pytest.raises(ValueError):
        SignatureIdentity(**values)


@pytest.mark.parametrize(
    "value", [None, True, 1, {}, [], "invalid"]
)
def test_invalid_signature_type(value):
    with pytest.raises(ValueError):
        observation(signature=value)


@pytest.mark.parametrize(
    "field", ["source_ip", "destination_ip"]
)
@pytest.mark.parametrize(
    "value",
    [
        True, 123, "", " invalid", "999.1.1.1",
        "192.0.2.1/24", "fe80::1%eth0",
    ],
)
def test_invalid_ip(field, value):
    with pytest.raises(ValueError):
        observation(**{field: value})


def test_ipv6_normalization():
    item = observation(source_ip="2001:0db8:0000::1")

    assert item.source_ip == "2001:db8::1"


def test_missing_network_addresses_permitted():
    item = observation(
        source_ip=None,
        destination_ip=None,
    )

    assert item.source_ip is None
    assert item.destination_ip is None


@pytest.mark.parametrize(
    "field", ["source_port", "destination_port"]
)
@pytest.mark.parametrize(
    "value", [True, False, -1, 65536, "443", 1.5]
)
def test_invalid_ports(field, value):
    with pytest.raises(ValueError):
        observation(**{field: value})


@pytest.mark.parametrize(
    "value", [0, 1, 443, 65535, None]
)
def test_valid_port_boundaries(value):
    assert observation(
        destination_port=value
    ).destination_port == value


@pytest.mark.parametrize(
    "protocol",
    [
        None,
        NetworkProtocol.ICMP,
        NetworkProtocol.ICMPV6,
        NetworkProtocol.OTHER,
    ],
)
def test_nontransport_protocol_rejects_ports(protocol):
    with pytest.raises(ValueError):
        observation(protocol=protocol)


@pytest.mark.parametrize(
    "protocol", list(NetworkProtocol)
)
def test_valid_protocol_without_ports(protocol):
    item = observation(
        protocol=protocol,
        source_port=None,
        destination_port=None,
    )

    assert item.protocol is protocol


@pytest.mark.parametrize(
    "value", ["TCP", "tcp", True, 1, {}]
)
def test_invalid_protocol_type(value):
    with pytest.raises(ValueError):
        observation(protocol=value)


@pytest.mark.parametrize(
    "value", [True, False, 0, -1, 256, "1", 1.5]
)
def test_invalid_reported_severity(value):
    with pytest.raises(ValueError):
        observation(reported_severity=value)


@pytest.mark.parametrize(
    "value", [None, 1, 2, 3, 255]
)
def test_reported_severity_does_not_change_category(value):
    result = classify(
        observation(reported_severity=value)
    )

    assert result.category is ThreatCategory.RECONNAISSANCE
    assert_no_authority(result)


@pytest.mark.parametrize(
    "value", [None, True, "UNKNOWN", ThreatCategory.UNKNOWN]
)
def test_invalid_rule_category(value):
    with pytest.raises(ValueError):
        rule(category=value)


def test_duplicate_signature_rule_rejected():
    with pytest.raises(ValueError):
        policy(rules=(rule(), rule()))


def test_conflicting_signature_rule_rejected():
    with pytest.raises(ValueError):
        policy(rules=(
            rule(),
            rule(category=ThreatCategory.POLICY_VIOLATION),
        ))


@pytest.mark.parametrize(
    "value", [None, True, [], {}, (None,), ("rule",)]
)
def test_invalid_policy_rule_inventory(value):
    with pytest.raises(ValueError):
        policy(rules=value)


def test_policy_inventory_limit():
    with pytest.raises(ValueError):
        policy(rules=(rule(),) * (MAX_POLICY_RULES + 1))


@pytest.mark.parametrize(
    "field", ["policy_id", "policy_version"]
)
@pytest.mark.parametrize(
    "value", [None, True, "", " bad", 1, "x" * 257]
)
def test_invalid_policy_identity(field, value):
    with pytest.raises(ValueError):
        policy(**{field: value})


def test_policy_fingerprint_independent_of_rule_order():
    first = rule()
    second = rule(signature=OTHER_SIGNATURE)

    left = policy(rules=(first, second))
    right = policy(rules=(second, first))

    assert left.policy_fingerprint == right.policy_fingerprint
    assert left.rules == right.rules


def test_policy_version_changes_fingerprint():
    assert (
        policy().policy_fingerprint
        != policy(policy_version="2").policy_fingerprint
    )


def test_policy_category_changes_fingerprint():
    changed = policy(rules=(
        rule(category=ThreatCategory.POLICY_VIOLATION),
    ))

    assert (
        policy().policy_fingerprint
        != changed.policy_fingerprint
    )


@pytest.mark.parametrize(
    "field,value",
    [
        ("component_id", "other-component"),
        ("formation", "secondary"),
        ("component_generation", 3),
        ("sensor_id", "other-sensor"),
        ("observer_id", "other-observer"),
        ("record_digest", "b" * 64),
        ("event_at", NOW - timedelta(seconds=1)),
        ("observed_at", NOW + timedelta(seconds=1)),
        ("signature", OTHER_SIGNATURE),
        ("source_ip", "192.0.2.11"),
        ("destination_ip", "198.51.100.21"),
        ("protocol", NetworkProtocol.UDP),
        ("source_port", 50001),
        ("destination_port", 8443),
        ("reported_severity", 2),
    ],
)
def test_observation_identity_binds_fields(field, value):
    assert (
        observation().observation_id
        != observation(**{field: value}).observation_id
    )


def test_observation_payload_is_detached():
    item = observation()
    before = item.observation_id

    payload = item.payload()
    payload["signature"]["signature_id"] = 20

    assert item.observation_id == before


def test_classification_is_deterministic():
    assert classify() == classify()
    assert (
        classify().classification_id
        == classify().classification_id
    )


def test_classification_binds_policy_version():
    first = classify()
    second = classify(selected_policy=policy(
        policy_version="2"
    ))

    assert first.classification_id != second.classification_id


def test_classification_binds_observation():
    first = classify()
    second = classify(observation(
        record_digest="b" * 64
    ))

    assert first.classification_id != second.classification_id


def test_timezone_normalization_preserves_identity():
    offset = timezone(timedelta(hours=5, minutes=30))

    item = observation(
        event_at=NOW.astimezone(offset),
        observed_at=NOW.astimezone(offset),
    )

    assert item.observation_id == observation().observation_id
    assert item.observed_at.tzinfo is timezone.utc


@pytest.mark.parametrize(
    "value", [None, True, 60, timedelta(0), timedelta(seconds=-1)]
)
def test_invalid_freshness_threshold(value):
    with pytest.raises(ValueError):
        classify(max_age=value)


@pytest.mark.parametrize(
    "value", [None, True, "now", datetime(2026, 1, 1)]
)
def test_invalid_evaluation_timestamp(value):
    with pytest.raises(ValueError):
        classify(evaluated_at=value)


@pytest.mark.parametrize(
    "value", [True, 1, {}, [], "invalid"]
)
def test_invalid_observation_input(value):
    with pytest.raises(ValueError):
        classify(item=value)


@pytest.mark.parametrize(
    "value", [True, 1, {}, [], "invalid"]
)
def test_invalid_policy_input(value):
    with pytest.raises(ValueError):
        classify(selected_policy=value)


def test_immutable_observation():
    item = observation()

    with pytest.raises(FrozenInstanceError):
        item.sensor_id = "changed"


def test_immutable_signature():
    with pytest.raises(FrozenInstanceError):
        SIGNATURE.signature_id = 2


def test_immutable_policy():
    item = policy()

    with pytest.raises(FrozenInstanceError):
        item.rules = ()


def test_immutable_classification():
    item = classify()

    with pytest.raises(FrozenInstanceError):
        item.category = ThreatCategory.UNKNOWN


def test_no_operational_execution_methods():
    for name in (
        "execute", "block_host", "apply_action",
        "recover", "rotate", "remediate",
        "modify_network", "set_component_status",
        "ingest", "authorize",
    ):
        assert not hasattr(ThreatClassifier, name)
