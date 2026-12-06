"""Permanent severity and confidence assessment regressions."""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
from itertools import product

import pytest

from backend.app.models.threat_models import (
    ThreatObservation,
    ThreatCategory,
    SignatureIdentity,
)

from backend.app.core.threat_classifier import (
    ThreatClassificationPolicy,
    ThreatClassificationRule,
)

from backend.app.core.threat_assessment import (
    ThreatSeverity,
    EvidenceConfidence,
    AssessmentState,
    SeverityRule,
    ThreatAssessmentPolicy,
    ThreatEvidenceQuality,
    ThreatAssessmentService,
    EVIDENCE_CHECKS,
)

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
LIMIT = timedelta(seconds=60)
SIG = SignatureIdentity(1, 1000001, 1)

OBS = ThreatObservation(
    component_id="L1-PRIMARY-ACTIVE",
    formation="primary",
    layer_id=1,
    component_generation=2,
    sensor_id="laboratory-sensor",
    observer_id="laboratory-observer",
    record_digest="a" * 64,
    event_at=NOW,
    observed_at=NOW,
    signature=SIG,
)

CLASSIFICATION_POLICY = ThreatClassificationPolicy(
    policy_id="laboratory-classification",
    policy_version="1",
    rules=(
        ThreatClassificationRule(
            signature=SIG,
            category=ThreatCategory.RECONNAISSANCE,
        ),
    ),
)


def policy(**changes):
    values = {
        "policy_id": "laboratory-assessment",
        "policy_version": "1",
        "classification_policy_fingerprint":
            CLASSIFICATION_POLICY.policy_fingerprint,
        "severity_rules": (
            SeverityRule(
                ThreatCategory.RECONNAISSANCE,
                ThreatSeverity.HIGH,
            ),
        ),
    }

    values.update(changes)
    return ThreatAssessmentPolicy(**values)


def quality(item=OBS, **changes):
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


def assess(**changes):
    values = {
        "observation": OBS,
        "classification_policy": CLASSIFICATION_POLICY,
        "assessment_policy": policy(),
        "evidence": quality(),
        "expected_component_id": OBS.component_id,
        "expected_formation": OBS.formation,
        "expected_component_generation":
            OBS.component_generation,
        "expected_sensor_id": OBS.sensor_id,
        "expected_observer_id": OBS.observer_id,
        "evaluated_at": NOW,
        "max_age": LIMIT,
    }

    values.update(changes)

    return ThreatAssessmentService.assess(**values)


def assert_no_authority(result):
    assert result.operational_evidence_authenticated is False
    assert result.corroboration_independently_verified is False
    assert result.compromise_confirmed is False
    assert result.defensive_execution_authorized is False
    assert result.automatic_recovery_authorized is False


@pytest.mark.parametrize(
    "measurements",
    list(product((True, False, None), repeat=4)),
)
def test_complete_evidence_quality_matrix(measurements):
    item = quality(**dict(
        zip(EVIDENCE_CHECKS, measurements)
    ))

    result = assess(evidence=item)
    mandatory = measurements[:3]

    if False in mandatory:
        assert result.state is AssessmentState.BLOCKED
        assert result.severity is ThreatSeverity.UNKNOWN
        assert result.confidence is EvidenceConfidence.UNKNOWN

    elif None in mandatory:
        assert result.state is AssessmentState.INDETERMINATE
        assert result.severity is ThreatSeverity.HIGH
        assert result.confidence is EvidenceConfidence.UNKNOWN

    else:
        assert result.state is AssessmentState.ASSESSED
        assert result.severity is ThreatSeverity.HIGH

        expected = {
            True: EvidenceConfidence.HIGH,
            False: EvidenceConfidence.LOW,
            None: EvidenceConfidence.MEDIUM,
        }

        assert result.confidence is expected[measurements[3]]

    assert_no_authority(result)


@pytest.mark.parametrize(
    "severity",
    [
        item for item in ThreatSeverity
        if item is not ThreatSeverity.UNKNOWN
    ],
)
@pytest.mark.parametrize(
    "corroboration,confidence",
    [
        (True, EvidenceConfidence.HIGH),
        (False, EvidenceConfidence.LOW),
        (None, EvidenceConfidence.MEDIUM),
    ],
)
def test_severity_independent_of_confidence(
    severity, corroboration, confidence
):
    selected = policy(severity_rules=(
        SeverityRule(
            ThreatCategory.RECONNAISSANCE,
            severity,
        ),
    ))

    result = assess(
        assessment_policy=selected,
        evidence=quality(
            independent_corroboration_reported=corroboration
        ),
    )

    assert result.state is AssessmentState.ASSESSED
    assert result.severity is severity
    assert result.confidence is confidence
    assert_no_authority(result)


@pytest.mark.parametrize(
    "category",
    [
        item for item in ThreatCategory
        if item is not ThreatCategory.UNKNOWN
    ],
)
def test_all_classification_categories_supported(category):
    classification_policy = ThreatClassificationPolicy(
        policy_id="category-policy",
        policy_version="1",
        rules=(
            ThreatClassificationRule(SIG, category),
        ),
    )

    selected = policy(
        classification_policy_fingerprint=
            classification_policy.policy_fingerprint,
        severity_rules=(
            SeverityRule(category, ThreatSeverity.MEDIUM),
        ),
    )

    result = assess(
        classification_policy=classification_policy,
        assessment_policy=selected,
    )

    assert result.state is AssessmentState.ASSESSED
    assert result.category is category
    assert result.severity is ThreatSeverity.MEDIUM
    assert_no_authority(result)


def test_missing_evidence_preserves_advisory_severity():
    result = assess(evidence=None)

    assert result.state is AssessmentState.INDETERMINATE
    assert result.severity is ThreatSeverity.HIGH
    assert result.confidence is EvidenceConfidence.UNKNOWN
    assert result.evidence_id is None
    assert_no_authority(result)


def test_missing_severity_rule():
    result = assess(
        assessment_policy=policy(severity_rules=())
    )

    assert result.state is AssessmentState.INDETERMINATE
    assert result.severity is ThreatSeverity.UNKNOWN
    assert "SEVERITY_RULE_MISSING" in result.reasons
    assert_no_authority(result)


def test_unclassified_signature():
    item = replace(
        OBS, signature=SignatureIdentity(1, 1000002, 1)
    )

    result = assess(
        observation=item,
        evidence=quality(item),
    )

    assert result.state is AssessmentState.INDETERMINATE
    assert result.category is ThreatCategory.UNKNOWN
    assert result.severity is ThreatSeverity.UNKNOWN
    assert result.confidence is EvidenceConfidence.UNKNOWN


@pytest.mark.parametrize(
    "field,value",
    [
        ("observation_id", "b" * 64),
        ("component_id", "other-component"),
        ("observer_id", "other-observer"),
    ],
)
def test_evidence_identity_mismatch(field, value):
    result = assess(
        evidence=quality(**{field: value})
    )

    assert result.state is AssessmentState.BLOCKED
    assert_no_authority(result)


@pytest.mark.parametrize(
    "field,value",
    [
        ("expected_component_id", "other-component"),
        ("expected_formation", "secondary"),
        ("expected_component_generation", 3),
        ("expected_sensor_id", "other-sensor"),
        ("expected_observer_id", "other-observer"),
    ],
)
def test_classification_identity_failure(field, value):
    result = assess(**{field: value})

    assert result.state is AssessmentState.BLOCKED
    assert result.severity is ThreatSeverity.UNKNOWN
    assert result.confidence is EvidenceConfidence.UNKNOWN


def test_classification_policy_binding():
    result = assess(
        assessment_policy=policy(
            classification_policy_fingerprint="f" * 64
        )
    )

    assert result.state is AssessmentState.BLOCKED
    assert "CLASSIFICATION_POLICY_MISMATCH" in result.reasons


@pytest.mark.parametrize(
    "seconds,expected",
    [
        (0, AssessmentState.ASSESSED),
        (1, AssessmentState.ASSESSED),
        (59, AssessmentState.ASSESSED),
        (60, AssessmentState.ASSESSED),
        (61, AssessmentState.BLOCKED),
    ],
)
def test_freshness_boundaries(seconds, expected):
    result = assess(
        evaluated_at=NOW + timedelta(seconds=seconds)
    )

    assert result.state is expected
    assert_no_authority(result)


def test_future_quality_evidence_blocks():
    result = assess(
        evidence=quality(
            observed_at=NOW + timedelta(seconds=1)
        )
    )

    assert result.state is AssessmentState.BLOCKED
    assert "FUTURE_EVIDENCE" in result.reasons


def test_quality_cannot_precede_observation():
    result = assess(
        evidence=quality(
            observed_at=NOW - timedelta(seconds=1)
        )
    )

    assert result.state is AssessmentState.BLOCKED
    assert "EVIDENCE_PRECEDES_OBSERVATION" in result.reasons


def test_old_event_cannot_be_refreshed_by_new_evidence():
    item = replace(
        OBS, event_at=NOW - timedelta(seconds=61)
    )

    result = assess(
        observation=item,
        evidence=quality(item),
    )

    assert result.state is AssessmentState.BLOCKED


@pytest.mark.parametrize(
    "reported", [None, 1, 2, 3, 255]
)
def test_sensor_reported_severity_does_not_override_policy(reported):
    item = replace(OBS, reported_severity=reported)

    result = assess(
        observation=item,
        evidence=quality(item),
    )

    assert result.severity is ThreatSeverity.HIGH


@pytest.mark.parametrize("field", EVIDENCE_CHECKS)
@pytest.mark.parametrize("value", [0, 1, "true", [], {}])
def test_invalid_boolean_measurements(field, value):
    with pytest.raises(ValueError):
        quality(**{field: value})


@pytest.mark.parametrize(
    "field", ["component_id", "observer_id"]
)
@pytest.mark.parametrize(
    "value", [None, "", " bad", True, 1, "x" * 257]
)
def test_invalid_evidence_identifiers(field, value):
    with pytest.raises(ValueError):
        quality(**{field: value})


@pytest.mark.parametrize(
    "value",
    [None, True, "", "a" * 63, "A" * 64, "g" * 64],
)
def test_invalid_evidence_digest(value):
    with pytest.raises(ValueError):
        quality(observation_id=value)


@pytest.mark.parametrize(
    "value", [None, True, "now", datetime(2026, 1, 1)]
)
def test_invalid_evidence_timestamp(value):
    with pytest.raises(ValueError):
        quality(observed_at=value)


@pytest.mark.parametrize(
    "value", [None, True, "HIGH", ThreatSeverity.UNKNOWN]
)
def test_invalid_severity(value):
    with pytest.raises(ValueError):
        SeverityRule(ThreatCategory.RECONNAISSANCE, value)


@pytest.mark.parametrize(
    "value", [None, True, "RECONNAISSANCE", ThreatCategory.UNKNOWN]
)
def test_invalid_severity_category(value):
    with pytest.raises(ValueError):
        SeverityRule(value, ThreatSeverity.HIGH)


def test_duplicate_severity_rules():
    rule = SeverityRule(
        ThreatCategory.RECONNAISSANCE,
        ThreatSeverity.HIGH,
    )

    with pytest.raises(ValueError):
        policy(severity_rules=(rule, rule))


def test_conflicting_severity_rules():
    with pytest.raises(ValueError):
        policy(severity_rules=(
            SeverityRule(
                ThreatCategory.RECONNAISSANCE,
                ThreatSeverity.HIGH,
            ),
            SeverityRule(
                ThreatCategory.RECONNAISSANCE,
                ThreatSeverity.LOW,
            ),
        ))


@pytest.mark.parametrize(
    "value", [None, True, [], {}, (None,), ("rule",)]
)
def test_invalid_severity_rule_inventory(value):
    with pytest.raises(ValueError):
        policy(severity_rules=value)


@pytest.mark.parametrize(
    "field", ["policy_id", "policy_version"]
)
@pytest.mark.parametrize(
    "value", [None, True, "", " bad", 1, "x" * 257]
)
def test_invalid_policy_identifiers(field, value):
    with pytest.raises(ValueError):
        policy(**{field: value})


@pytest.mark.parametrize(
    "value", [None, True, "", "a" * 63, "A" * 64, "g" * 64]
)
def test_invalid_classification_policy_digest(value):
    with pytest.raises(ValueError):
        policy(classification_policy_fingerprint=value)


@pytest.mark.parametrize(
    "field",
    ["observation", "classification_policy", "assessment_policy"],
)
@pytest.mark.parametrize(
    "value", [None, True, {}, [], "invalid"]
)
def test_invalid_assessment_input(field, value):
    with pytest.raises(ValueError):
        assess(**{field: value})


@pytest.mark.parametrize(
    "value", [True, 1, {}, [], "invalid"]
)
def test_invalid_quality_input(value):
    with pytest.raises(ValueError):
        assess(evidence=value)


@pytest.mark.parametrize(
    "value", [None, True, 60, timedelta(0), timedelta(seconds=-1)]
)
def test_invalid_freshness_threshold(value):
    with pytest.raises(ValueError):
        assess(max_age=value)


def test_policy_order_independent_fingerprint():
    first = SeverityRule(
        ThreatCategory.RECONNAISSANCE,
        ThreatSeverity.LOW,
    )

    second = SeverityRule(
        ThreatCategory.EXPLOIT_ATTEMPT,
        ThreatSeverity.HIGH,
    )

    assert (
        policy(severity_rules=(first, second)).policy_fingerprint
        == policy(severity_rules=(second, first)).policy_fingerprint
    )


def test_policy_version_changes_assessment_identity():
    assert (
        assess().assessment_id
        != assess(
            assessment_policy=policy(policy_version="2")
        ).assessment_id
    )


def test_quality_changes_assessment_identity():
    assert (
        assess().assessment_id
        != assess(
            evidence=quality(
                independent_corroboration_reported=False
            )
        ).assessment_id
    )


def test_quality_payload_detached():
    item = quality()
    before = item.evidence_id

    payload = item.payload()
    payload["observer_id"] = "changed"

    assert item.evidence_id == before


def test_deterministic_assessment():
    assert assess() == assess()
    assert assess().assessment_id == assess().assessment_id


def test_timezone_normalization():
    offset = timezone(timedelta(hours=5, minutes=30))

    result = assess(
        evidence=quality(observed_at=NOW.astimezone(offset)),
        evaluated_at=NOW.astimezone(offset),
    )

    assert result == assess()
    assert result.evaluated_at.tzinfo is timezone.utc


def test_immutable_policy():
    item = policy()

    with pytest.raises(FrozenInstanceError):
        item.policy_version = "changed"


def test_immutable_quality():
    item = quality()

    with pytest.raises(FrozenInstanceError):
        item.observer_id = "changed"


def test_immutable_assessment():
    item = assess()

    with pytest.raises(FrozenInstanceError):
        item.severity = ThreatSeverity.CRITICAL


def test_no_operational_methods():
    for name in (
        "execute", "apply_action", "block_host", "recover",
        "rotate", "remediate", "authorize",
        "modify_network", "set_component_status",
    ):
        assert not hasattr(ThreatAssessmentService, name)
