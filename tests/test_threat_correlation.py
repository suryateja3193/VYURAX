"""Permanent threat correlation and advisory decision tests."""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
from itertools import permutations

import pytest

from backend.app.models.threat_models import (
    ThreatObservation,
    ThreatCategory,
    SignatureIdentity,
    NetworkProtocol,
)

from backend.app.core.threat_classifier import (
    ThreatClassificationPolicy,
    ThreatClassificationRule,
)

from backend.app.core.threat_assessment import (
    ThreatAssessmentPolicy,
    ThreatEvidenceQuality,
    ThreatSeverity,
    EvidenceConfidence,
    SeverityRule,
    EVIDENCE_CHECKS,
)

from backend.app.core.threat_correlation import (
    ThreatCorrelationPolicy,
    ThreatCorrelationInput,
    ThreatCorrelationService,
    CorrelationState,
    ReviewPriority,
    MAX_CORRELATION_INPUTS,
    MAX_CORRELATION_WINDOW,
    review_priority,
)

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
LIMIT = timedelta(seconds=60)
SIG = SignatureIdentity(1, 1000001, 1)
OTHER_SIG = SignatureIdentity(1, 1000002, 1)

CLASSIFICATION = ThreatClassificationPolicy(
    "laboratory-classification",
    "1",
    (
        ThreatClassificationRule(
            SIG,
            ThreatCategory.RECONNAISSANCE,
        ),
        ThreatClassificationRule(
            OTHER_SIG,
            ThreatCategory.EXPLOIT_ATTEMPT,
        ),
    ),
)

ASSESSMENT = ThreatAssessmentPolicy(
    "laboratory-assessment",
    "1",
    CLASSIFICATION.policy_fingerprint,
    (
        SeverityRule(
            ThreatCategory.RECONNAISSANCE,
            ThreatSeverity.HIGH,
        ),
        SeverityRule(
            ThreatCategory.EXPLOIT_ATTEMPT,
            ThreatSeverity.CRITICAL,
        ),
    ),
)


def policy(**changes):
    values = {
        "policy_id": "laboratory-correlation",
        "policy_version": "1",
        "assessment_policy_fingerprint":
            ASSESSMENT.policy_fingerprint,
        "correlation_window": LIMIT,
    }

    values.update(changes)
    return ThreatCorrelationPolicy(**values)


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
        "signature": SIG,
        "source_ip": "192.0.2.10",
        "destination_ip": "198.51.100.20",
        "protocol": NetworkProtocol.TCP,
        "source_port": 50000,
        "destination_port": 443,
    }

    values.update(changes)
    return ThreatObservation(**values)


def quality(item, **changes):
    values = {
        "observation_id": item.observation_id,
        "component_id": item.component_id,
        "observer_id": item.observer_id,
        "observed_at": NOW,
        **{
            name: True
            for name in EVIDENCE_CHECKS
        },
    }

    values.update(changes)
    return ThreatEvidenceQuality(**values)


def entry(item=None, **changes):
    if item is None:
        item = observation()

    return ThreatCorrelationInput(
        item,
        quality(item, **changes),
    )


def correlate(**changes):
    values = {
        "inputs": (entry(),),
        "classification_policy": CLASSIFICATION,
        "assessment_policy": ASSESSMENT,
        "correlation_policy": policy(),
        "expected_component_id": "L1-PRIMARY-ACTIVE",
        "expected_formation": "primary",
        "expected_component_generation": 2,
        "expected_sensor_id": "laboratory-sensor",
        "expected_observer_id": "laboratory-observer",
        "evaluated_at": NOW,
        "max_age": LIMIT,
    }

    values.update(changes)
    return ThreatCorrelationService.correlate(**values)


def assert_no_authority(result):
    for name in (
        "compromise_confirmed",
        "operational_evidence_authenticated",
        "independent_corroboration_established",
        "defensive_execution_authorized",
        "automatic_recovery_authorized",
        "firewall_modification_authorized",
        "defensive_rotation_authorized",
        "remediation_authorized",
    ):
        assert getattr(result, name) is False


def test_single_observation():
    result = correlate()

    assert result.state is CorrelationState.CORRELATED
    assert result.unique_observation_count == 1
    assert len(result.groups) == 1
    assert result.groups[0].priority is ReviewPriority.HIGH
    assert_no_authority(result)


@pytest.mark.parametrize("count", [1, 2, 3, 10, 256])
def test_repeated_record_deduplication(count):
    result = correlate(inputs=(entry(),) * count)

    assert result.state is CorrelationState.CORRELATED
    assert result.input_count == count
    assert result.unique_observation_count == 1
    assert result.duplicate_count == count - 1
    assert result.groups[0].unique_observation_count == 1
    assert_no_authority(result)


def test_repetition_does_not_increase_confidence():
    item = entry(
        independent_corroboration_reported=False
    )

    result = correlate(inputs=(item,) * 10)

    assert result.groups[0].confidence is EvidenceConfidence.LOW
    assert result.groups[0].severity is ThreatSeverity.HIGH
    assert_no_authority(result)


def test_related_distinct_records_grouped():
    result = correlate(inputs=(
        entry(),
        entry(observation(record_digest="b" * 64)),
    ))

    assert result.state is CorrelationState.CORRELATED
    assert result.unique_observation_count == 2
    assert len(result.groups) == 1
    assert result.groups[0].unique_observation_count == 2
    assert_no_authority(result)


@pytest.mark.parametrize(
    "corroboration,confidence",
    [
        (True, EvidenceConfidence.HIGH),
        (False, EvidenceConfidence.LOW),
        (None, EvidenceConfidence.MEDIUM),
    ],
)
def test_group_retains_lowest_confidence(
    corroboration, confidence
):
    result = correlate(inputs=(
        entry(),
        entry(
            observation(record_digest="b" * 64),
            independent_corroboration_reported=corroboration,
        ),
    ))

    assert result.groups[0].confidence is confidence
    assert_no_authority(result)


@pytest.mark.parametrize(
    "field,value",
    [
        ("source_ip", "192.0.2.11"),
        ("destination_ip", "198.51.100.21"),
        ("signature", OTHER_SIG),
        ("protocol", NetworkProtocol.UDP),
    ],
)
def test_unrelated_records_remain_separate(field, value):
    result = correlate(inputs=(
        entry(),
        entry(observation(
            record_digest="b" * 64,
            **{field: value},
        )),
    ))

    assert result.state is CorrelationState.CORRELATED
    assert len(result.groups) == 2


@pytest.mark.parametrize(
    "field,value",
    [
        ("source_ip", None),
        ("destination_ip", None),
        ("protocol", None),
        ("protocol", NetworkProtocol.OTHER),
    ],
)
def test_missing_grouping_identity_does_not_merge(field, value):
    changes = {field: value}

    if field == "protocol":
        changes.update({
            "source_port": None,
            "destination_port": None,
        })

    result = correlate(inputs=(
        entry(observation(**changes)),
        entry(observation(
            record_digest="b" * 64,
            **changes,
        )),
    ))

    assert result.state is CorrelationState.CORRELATED
    assert len(result.groups) == 2


@pytest.mark.parametrize(
    "field,value",
    [
        ("component_id", "other-component"),
        ("formation", "secondary"),
        ("component_generation", 3),
        ("sensor_id", "other-sensor"),
        ("observer_id", "other-observer"),
    ],
)
def test_cross_identity_correlation_blocks(field, value):
    result = correlate(inputs=(
        entry(),
        entry(observation(
            record_digest="b" * 64,
            **{field: value},
        )),
    ))

    assert result.state is CorrelationState.BLOCKED
    assert result.groups == ()
    assert_no_authority(result)


@pytest.mark.parametrize(
    "field,value",
    [
        ("source_ip", "192.0.2.11"),
        ("destination_ip", "198.51.100.21"),
        ("signature", OTHER_SIG),
        ("component_generation", 3),
        ("reported_severity", 3),
        ("event_at", NOW - timedelta(seconds=1)),
        ("source_port", 50001),
    ],
)
def test_conflicting_record_representations_block(field, value):
    result = correlate(inputs=(
        entry(),
        entry(observation(**{field: value})),
    ))

    assert result.state is CorrelationState.BLOCKED
    assert result.groups == ()
    assert any(
        reason.startswith(
            "CONFLICTING_RECORD_REPRESENTATION:"
        )
        for reason in result.reasons
    )


@pytest.mark.parametrize("value", [False, None])
def test_conflicting_quality_for_same_record_blocks(value):
    result = correlate(inputs=(
        entry(),
        entry(
            independent_corroboration_reported=value
        ),
    ))

    assert result.state is CorrelationState.BLOCKED
    assert result.groups == ()


@pytest.mark.parametrize("name", EVIDENCE_CHECKS[:3])
@pytest.mark.parametrize(
    "value,state",
    [
        (False, CorrelationState.BLOCKED),
        (None, CorrelationState.INDETERMINATE),
    ],
)
def test_failed_or_missing_evidence_propagates(
    name, value, state
):
    result = correlate(inputs=(
        entry(**{name: value}),
    ))

    assert result.state is state
    assert result.groups == ()
    assert_no_authority(result)


def test_missing_quality():
    result = correlate(inputs=(
        ThreatCorrelationInput(observation(), None),
    ))

    assert result.state is CorrelationState.INDETERMINATE
    assert result.groups == ()


def test_unclassified_record():
    result = correlate(inputs=(
        entry(observation(
            signature=SignatureIdentity(1, 999999, 1)
        )),
    ))

    assert result.state is CorrelationState.INDETERMINATE
    assert result.groups == ()


def test_empty_inventory():
    result = correlate(inputs=())

    assert result.state is CorrelationState.INDETERMINATE
    assert result.unique_observation_count == 0
    assert result.groups == ()


def test_blocked_member_prevents_partial_groups():
    result = correlate(inputs=(
        entry(),
        entry(
            observation(record_digest="b" * 64),
            record_integrity_consistent=False,
        ),
    ))

    assert result.state is CorrelationState.BLOCKED
    assert result.groups == ()


def test_unknown_member_prevents_partial_groups():
    result = correlate(inputs=(
        entry(),
        entry(
            observation(record_digest="b" * 64),
            record_integrity_consistent=None,
        ),
    ))

    assert result.state is CorrelationState.INDETERMINATE
    assert result.groups == ()


def test_blocked_priority_over_unknown():
    result = correlate(inputs=(
        entry(record_integrity_consistent=None),
        entry(
            observation(record_digest="b" * 64),
            sensor_identity_consistent=False,
        ),
    ))

    assert result.state is CorrelationState.BLOCKED
    assert result.groups == ()


@pytest.mark.parametrize(
    "age,expected",
    [
        (0, CorrelationState.CORRELATED),
        (29, CorrelationState.CORRELATED),
        (30, CorrelationState.CORRELATED),
        (31, CorrelationState.BLOCKED),
        (60, CorrelationState.BLOCKED),
        (61, CorrelationState.BLOCKED),
    ],
)
def test_correlation_window(age, expected):
    result = correlate(
        inputs=(
            entry(observation(
                event_at=NOW - timedelta(seconds=age)
            )),
        ),
        correlation_policy=policy(
            correlation_window=timedelta(seconds=30)
        ),
    )

    assert result.state is expected


def test_stale_observation():
    timestamp = NOW - timedelta(seconds=61)

    result = correlate(inputs=(
        entry(observation(
            event_at=timestamp,
            observed_at=timestamp,
        )),
    ))

    assert result.state is CorrelationState.BLOCKED


def test_future_observation():
    timestamp = NOW + timedelta(seconds=1)

    item = observation(
        event_at=timestamp,
        observed_at=timestamp,
    )

    result = correlate(inputs=(
        entry(item, observed_at=timestamp),
    ))

    assert result.state is CorrelationState.BLOCKED


def test_assessment_policy_binding():
    result = correlate(
        correlation_policy=policy(
            assessment_policy_fingerprint="f" * 64
        )
    )

    assert result.state is CorrelationState.BLOCKED
    assert result.groups == ()


def test_classification_policy_binding():
    changed = replace(
        CLASSIFICATION,
        policy_version="2",
    )

    result = correlate(
        classification_policy=changed
    )

    assert result.state is CorrelationState.BLOCKED
    assert result.groups == ()


def test_critical_low_confidence_remains_advisory():
    result = correlate(inputs=(
        entry(
            observation(signature=OTHER_SIG),
            independent_corroboration_reported=False,
        ),
    ))

    group = result.groups[0]

    assert group.severity is ThreatSeverity.CRITICAL
    assert group.confidence is EvidenceConfidence.LOW
    assert group.priority is ReviewPriority.URGENT
    assert_no_authority(result)


@pytest.mark.parametrize(
    "severity,priority",
    [
        (ThreatSeverity.UNKNOWN, ReviewPriority.NONE),
        (ThreatSeverity.INFORMATIONAL, ReviewPriority.ROUTINE),
        (ThreatSeverity.LOW, ReviewPriority.ROUTINE),
        (ThreatSeverity.MEDIUM, ReviewPriority.STANDARD),
        (ThreatSeverity.HIGH, ReviewPriority.HIGH),
        (ThreatSeverity.CRITICAL, ReviewPriority.URGENT),
    ],
)
def test_priority_mapping(severity, priority):
    assert review_priority(severity) is priority


@pytest.mark.parametrize(
    "value", [None, True, 1, "CRITICAL", {}]
)
def test_invalid_priority_input(value):
    with pytest.raises(ValueError):
        review_priority(value)


def test_deterministic_input_order():
    items = (
        entry(),
        entry(observation(record_digest="b" * 64)),
        entry(observation(
            record_digest="c" * 64,
            signature=OTHER_SIG,
        )),
    )

    expected = correlate(inputs=items)

    for ordering in permutations(items):
        actual = correlate(inputs=ordering)

        assert actual == expected
        assert actual.correlation_id == expected.correlation_id


def test_deterministic_conflicting_order():
    first = entry()
    second = entry(observation(
        source_ip="192.0.2.11"
    ))

    assert (
        correlate(inputs=(first, second))
        == correlate(inputs=(second, first))
    )


def test_group_event_time_bounds():
    earlier = observation(
        event_at=NOW - timedelta(seconds=20)
    )

    later = observation(record_digest="b" * 64)

    result = correlate(inputs=(
        entry(later),
        entry(earlier),
    ))

    group = result.groups[0]

    assert group.first_event_at == earlier.event_at
    assert group.last_event_at == later.event_at


def test_policy_version_changes_result_identity():
    assert (
        correlate().correlation_id
        != correlate(
            correlation_policy=policy(
                policy_version="2"
            )
        ).correlation_id
    )


def test_blocked_results_bind_input_identity():
    first = correlate(inputs=(
        entry(observation(component_generation=3)),
    ))

    second = correlate(inputs=(
        entry(observation(component_generation=4)),
    ))

    assert first.state is CorrelationState.BLOCKED
    assert second.state is CorrelationState.BLOCKED
    assert first.correlation_id != second.correlation_id


def test_duplicate_count_bound_to_result_identity():
    assert (
        correlate().correlation_id
        != correlate(inputs=(entry(), entry())).correlation_id
    )


@pytest.mark.parametrize(
    "value",
    [
        None, True, [], {},
        (None,), ("entry",),
    ],
)
def test_invalid_inventory(value):
    with pytest.raises(ValueError):
        correlate(inputs=value)


def test_inventory_limit():
    with pytest.raises(ValueError):
        correlate(
            inputs=(entry(),) * (MAX_CORRELATION_INPUTS + 1)
        )


@pytest.mark.parametrize(
    "field",
    ["classification_policy", "assessment_policy",
     "correlation_policy"],
)
@pytest.mark.parametrize(
    "value", [None, True, {}, [], "invalid"]
)
def test_invalid_policy_input(field, value):
    with pytest.raises(ValueError):
        correlate(**{field: value})


@pytest.mark.parametrize(
    "value",
    [
        None, True, 60, timedelta(0),
        timedelta(seconds=-1),
        MAX_CORRELATION_WINDOW + timedelta(seconds=1),
    ],
)
def test_invalid_correlation_window(value):
    with pytest.raises(ValueError):
        policy(correlation_window=value)


@pytest.mark.parametrize(
    "field", ["policy_id", "policy_version"]
)
@pytest.mark.parametrize(
    "value", [None, True, "", " bad", 1, "x" * 257]
)
def test_invalid_policy_identifier(field, value):
    with pytest.raises(ValueError):
        policy(**{field: value})


@pytest.mark.parametrize(
    "value",
    [None, True, "", "a" * 63, "A" * 64, "g" * 64],
)
def test_invalid_policy_fingerprint(value):
    with pytest.raises(ValueError):
        policy(assessment_policy_fingerprint=value)


@pytest.mark.parametrize(
    "value", [None, True, 60, timedelta(0), timedelta(seconds=-1)]
)
def test_invalid_max_age(value):
    with pytest.raises(ValueError):
        correlate(max_age=value)


@pytest.mark.parametrize(
    "value", [None, True, "now", datetime(2026, 1, 1)]
)
def test_invalid_evaluation_timestamp(value):
    with pytest.raises(ValueError):
        correlate(evaluated_at=value)


@pytest.mark.parametrize(
    "value", [None, True, {}, [], "invalid"]
)
def test_invalid_input_observation(value):
    with pytest.raises(ValueError):
        ThreatCorrelationInput(value, None)


@pytest.mark.parametrize(
    "value", [True, 1, {}, [], "invalid"]
)
def test_invalid_input_quality(value):
    with pytest.raises(ValueError):
        ThreatCorrelationInput(observation(), value)


def test_policy_payload_detached():
    item = policy()
    before = item.policy_fingerprint

    payload = item.payload()
    payload["policy_version"] = "changed"

    assert item.policy_fingerprint == before


def test_group_payload_detached():
    group = correlate().groups[0]
    before = group.group_id

    payload = group.payload()
    payload["observation_ids"].clear()

    assert group.group_id == before


def test_immutable_policy():
    item = policy()

    with pytest.raises(FrozenInstanceError):
        item.policy_id = "changed"


def test_immutable_input():
    item = entry()

    with pytest.raises(FrozenInstanceError):
        item.evidence = None


def test_immutable_group():
    group = correlate().groups[0]

    with pytest.raises(FrozenInstanceError):
        group.priority = ReviewPriority.URGENT


def test_immutable_result():
    result = correlate()

    with pytest.raises(FrozenInstanceError):
        result.groups = ()


def test_timezone_normalization():
    offset = timezone(timedelta(hours=5, minutes=30))

    result = correlate(
        evaluated_at=NOW.astimezone(offset)
    )

    assert result == correlate()
    assert result.evaluated_at.tzinfo is timezone.utc


def test_no_operational_methods():
    for name in (
        "execute", "apply_action", "block_host",
        "recover", "rotate", "remediate",
        "authorize", "modify_network",
        "set_component_status",
    ):
        assert not hasattr(ThreatCorrelationService, name)
